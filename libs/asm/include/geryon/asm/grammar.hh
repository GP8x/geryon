#pragma once

// The assembler's grammar: a context-free grammar built from a language's tables, one production
// per distinct printed form, each with the semantics of the constructors printing that way; and
// the terminals' matching (there is no lexer: each terminal the parser expects is asked what it
// matches at the current position).

#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/asm/model.hh"
#include "geryon/asm/records.hh"

namespace geryon::program {
class SymbolTable;
struct Equate;
}  // namespace geryon::program

namespace geryon::assembler {

class NumericSymbols;
class Grammar;

/// An AssemblySymbol: non-terminals and the terminal kinds.
struct GSymbol {
  /// The Wild ones are the wildcard assembler's terminals (WildAssemblyTerminal): a wildcard in
  /// backticks where the symbol they stand for would be.
  enum class Kind : std::uint8_t {
    NonTerminal,
    Numeric,
    NumericMap,
    StringMap,
    String,
    WhiteSpace,
    Eoi,
    ExtNonTerminal,
    WildSubtable,
    WildNumeric,
    WildNumericMap,
    WildStringMap,
    WildString
  };
  Kind kind = Kind::NonTerminal;
  std::string name;  ///< getName
  std::string key;   ///< toString: what orders, compares and hashes symbols
  // Numeric: its export's bits and space.
  int bits = 0;
  const program::AddressSpace* space = nullptr;
  std::map<std::int64_t, int> number_map;  ///< NumericMap: value to its (last) index (Q6)
  std::vector<std::int64_t> number_keys;   ///< NumericMap: the values as first put in its HashMap
  /// StringMap: (text, index) in HashSetValuedHashMap.entries() order, and its keys in keySet() order.
  std::vector<std::pair<std::string, int>> string_map;
  std::vector<std::string> string_keys;
  std::string str;                       ///< String: the text to match
  const Symbol* varnode = nullptr;       ///< String: a varnode operand's symbol (it takes an operand index)
  // ExtNonTerminal (the parser's): its states.
  int start = -1, end = -1;

  [[nodiscard]] bool terminal() const { return kind != Kind::NonTerminal && kind != Kind::ExtNonTerminal; }
  [[nodiscard]] bool wild() const { return kind >= Kind::WildSubtable; }
  /// takesOperandIndex: everything but separators and whitespace (and a wild register's).
  [[nodiscard]] bool takes_operand_index() const { return kind != Kind::WhiteSpace && kind != Kind::WildString && (kind != Kind::String || varnode != nullptr); }
};

/// A token a terminal matched (AssemblyParseToken and its numeric, symbol and whitespace kinds).
/// What follows a wildcard's name (WildAssemblyParseToken.Wildcard): nothing, "/regex",
/// "[..]" (numbers only) or "[lo..hi,…]" (those numbers).
struct Wildcard {
  enum class Kind : std::uint8_t { Free, Regex, Numeric, Ranges };
  Kind kind = Kind::Free;
  std::string name;
  std::string regex;
  std::vector<std::pair<std::int64_t, std::int64_t>> ranges;  ///< sorted by their lows
  /// Wildcard.parse. Throws JavaException where Java's would (a bad range, a bad pattern).
  [[nodiscard]] static Wildcard parse(const std::string& spec);
  /// test: a number (`text` none) or a name.
  [[nodiscard]] bool test(std::optional<std::int64_t> number, const std::string* text) const;
  /// The ranges' values in turn (RangesWildcard.stream), at most `limit` of them.
  [[nodiscard]] std::vector<std::int64_t> values(std::size_t limit) const;
};

struct Token {
  enum class Kind : std::uint8_t { Plain, Numeric, Label, WhiteSpace, TruncatedWhiteSpace, Wild };
  Kind kind = Kind::Plain;
  const GSymbol* term = nullptr;
  std::u16string str;
  std::int64_t value = 0;  ///< numeric tokens' (a map terminal's: the index)
  /// A wild token's: what was between the backticks, read.
  std::shared_ptr<const Wildcard> wildcard{};
  [[nodiscard]] bool numeric() const { return kind == Kind::Numeric || kind == Kind::Label; }
  /// hashCode, as the parse machines' dedupe needs it.
  [[nodiscard]] std::int32_t hash() const;
};

/// The terminal's tokens at `pos` (AssemblyTerminal.match), in Java's order.
[[nodiscard]] std::vector<Token> match_terminal(const GSymbol& term, std::u16string_view buffer, std::size_t pos, const NumericSymbols& symbols);
/// getSuggestions.
[[nodiscard]] std::vector<std::string> terminal_suggestions(const GSymbol& term, std::u16string_view got, const NumericSymbols& symbols);

/// A production: a left-hand side and its sentential form.
struct Production {
  const GSymbol* lhs = nullptr;
  std::vector<const GSymbol*> rhs;
  int idx = -1;
  /// WildAssemblyProduction: a wild non-terminal's, either the symbol or its wildcard; not a
  /// constructor's.
  bool wild = false;
  /// toString: "idx. [lhs] => rhs", the right side "e" when empty.
  [[nodiscard]] std::string str() const;
  /// The production's identity (compareTo equal): its left and right symbols' keys.
  [[nodiscard]] std::string identity() const;
  [[nodiscard]] std::int32_t hash() const;
};
/// compareTo: the left side's key, then the right side's keys in turn, a proper prefix first.
[[nodiscard]] int compare_productions(const Production& a, const Production& b);

/// AssemblyConstructorSemantic: a constructor as a production's meaning.
class Semantic {
 public:
  Semantic(const Grammar* grammar, const Constructor* cons, std::vector<int> indices) : grammar_(grammar), cons_(cons), indices_(std::move(indices)) {}
  [[nodiscard]] const Constructor* constructor() const { return cons_; }
  [[nodiscard]] const std::vector<int>& indices() const { return indices_; }
  /// addPattern: the decision tree's pattern as a record, unless an equal one is there.
  void add_pattern(const DisjointPattern& pattern);
  /// patterns, in the HashSet's order (generation goes through these).
  [[nodiscard]] std::vector<Res> patterns() const;
  /// getPatterns: each with the siblings that would win over it as forbids, in the HashSet's
  /// order (resolution goes through these).
  [[nodiscard]] const std::vector<Res>& upatterns() const;
  [[nodiscard]] std::string location() const { return cons_->loc(); }

 private:
  const Grammar* grammar_;
  const Constructor* cons_;
  std::vector<int> indices_;
  std::vector<Res> patterns_;  ///< insertion order, deduplicated
  mutable std::optional<std::vector<Res>> upatterns_;
};

class Grammar {
 public:
  /// buildGrammar and verify: every table's productions; the start is "instruction". `wild`: the
  /// wildcard assembler's (WildSleighAssemblerBuilder), each operand's symbol a wild non-terminal
  /// that's either it or a wildcard, and its records the wild factory's.
  [[nodiscard]] static Result<std::unique_ptr<Grammar>> build(const Language& language, bool wild = false);
  [[nodiscard]] bool wild() const { return wild_; }

  [[nodiscard]] const std::vector<Production*>& productions() const { return prod_list_; }
  /// productionsOf: the left side's productions in compareTo order.
  [[nodiscard]] std::vector<const Production*> productions_of(std::string_view name) const;
  /// getSemantics: the production's constructors' semantics, by constructor id.
  [[nodiscard]] std::vector<const Semantic*> semantics(const Production& p) const;
  [[nodiscard]] const Semantic* semantic(const Constructor* c) const;
  [[nodiscard]] const Production* pure_recursion(std::string_view lhs) const;
  [[nodiscard]] const std::map<std::string, Production*, std::less<>>& pure_recursive() const { return pure_recursive_; }
  [[nodiscard]] const std::string& start_name() const { return start_name_; }
  [[nodiscard]] bool contains(std::string_view name) const { return symbols_by_name_.contains(name); }
  [[nodiscard]] const std::map<std::string, const GSymbol*, std::less<>>& terminals() const { return terminals_; }
  [[nodiscard]] const GSymbol* non_terminal(std::string_view name) const;
  [[nodiscard]] const GSymbol* eoi() const { return eoi_; }
  [[nodiscard]] const GSymbol* white_space() const { return white_space_; }
  /// A table's decision-tree pairs as "For specialization check" records, made once.
  [[nodiscard]] const std::vector<Res>& siblings(const Table& table) const;

  /// The oracle's text: productions with their semantics' patterns, pure recursions, terminals.
  [[nodiscard]] std::string dump() const;

  // What the parser adds ($S => [instruction] $) and the extended grammar's symbols.
  const GSymbol* add_symbol(GSymbol s);
  void add_production(const GSymbol* lhs, std::vector<const GSymbol*> rhs);
  void set_start_name(std::string name) { start_name_ = std::move(name); }

 private:
  void add_production(Production* p);
  /// A table's productions to add once it's done, each identity once, in the order first seen.
  struct Pending {
    std::vector<Production*> list;
    std::set<std::string, std::less<>> seen;
  };
  /// A constructor's production: its semantics now, its place in the list then or, given
  /// `pending`, when the table's done (a subgrammar's combined after the wild ones it made).
  void add_production(const GSymbol* lhs, std::vector<const GSymbol*> rhs, const DisjointPattern& pattern, const Constructor* cons, std::vector<int> indices,
                      Pending* pending = nullptr);
  void combine(const Grammar& that);

  std::deque<GSymbol> symbol_store_;
  std::deque<Production> production_store_;
  std::deque<Semantic> semantic_store_;
  std::vector<Production*> prod_list_;
  std::map<std::string, std::map<std::string, Production*>, std::less<>> productions_;  ///< by LHS name, then identity
  std::map<std::string, std::map<int, Semantic*>, std::less<>> semantics_by_production_;  ///< by identity, then constructor order
  std::map<const Constructor*, Semantic*> semantics_by_constructor_;
  std::map<std::string, Production*, std::less<>> pure_recursive_;
  std::map<std::string, const GSymbol*, std::less<>> non_terminals_, terminals_, symbols_by_name_;
  std::string start_name_;
  const GSymbol* eoi_ = nullptr;
  const GSymbol* white_space_ = nullptr;
  bool wild_ = false;
  mutable std::map<const Table*, std::vector<Res>> siblings_;
};

/// AssemblyNumericSymbols: what a label or equate in an operand stands for. The language's
/// memory-mapped registers; a program adds its equates and symbols.
class NumericSymbols {
 public:
  NumericSymbols() = default;
  explicit NumericSymbols(const Language& language);
  /// AssemblyNumericSymbols.fromProgram: the language's labels, the program's equates by name,
  /// and its labels and functions (with the thunks that go to them) by name.
  [[nodiscard]] static NumericSymbols from_program(const Language& language, const program::SymbolTable& symbols, const std::vector<program::Equate>& equates);
  /// choose: the values a name could be in a space, ascending (signed).
  [[nodiscard]] std::vector<std::int64_t> choose(std::u16string_view name, const program::AddressSpace* space) const;
  [[nodiscard]] std::vector<std::string> suggestions(std::u16string_view got, const program::AddressSpace* space, int max) const;

  std::map<std::string, std::vector<std::pair<const program::AddressSpace*, std::uint64_t>>, std::less<>> labels;  ///< by name: space, byte offset
  std::map<std::string, std::set<std::int64_t>, std::less<>> equates;
  /// The program's labels and functions by name: each address (a function's thunks' too), and
  /// whether it's external.
  struct Place {
    const program::AddressSpace* space = nullptr;
    std::uint64_t offset = 0;
    bool external = false;
  };
  std::map<std::string, std::vector<Place>, std::less<>> program_symbols;
  bool program = false;
};

/// Java's Character tests over a UTF-16 code unit (ASCII exactly; other characters approximately).
[[nodiscard]] bool java_is_whitespace(char16_t c);
[[nodiscard]] bool java_is_letter_or_digit(char16_t c);
[[nodiscard]] bool java_is_identifier_part(char16_t c);

}  // namespace geryon::assembler
