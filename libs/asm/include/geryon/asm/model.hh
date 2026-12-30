#pragma once

// A SLEIGH language as Ghidra's assembler reads it: its symbols in id order, its tables'
// constructors and decision trees, their operands, display pieces, context changes and exports,
// the pattern expressions, and what Java's model adds (address spaces' sizes, memory-mapped
// registers as labels, the context register's size and .pspec defaults). Built once from
// libsla's decoding of the .sla and Geryon's Java-equivalent program model; everything after
// works on this, so it can be tested with hand-built languages.

#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/asm/pattern_block.hh"
#include "geryon/base/error.hh"

namespace geryon::lang {
class SleighDisassembler;
struct LanguageDescription;
}
namespace geryon::program {
class AddressFactory;
struct AddressSpace;
class RegisterModel;
struct ContextDefault;
}  // namespace geryon::program

namespace geryon::assembler {

struct Constructor;
struct Table;

/// A pattern expression (PatternExpression and its subclasses).
struct Expr {
  enum class Kind : std::uint8_t {
    TokenField,
    ContextField,
    Constant,
    OperandValue,
    StartInstruction,
    EndInstruction,
    Next2Instruction,
    Plus,
    Sub,
    Mult,
    LeftShift,
    RightShift,
    And,
    Or,
    Xor,
    Div,
    Minus,  ///< unary
    Not,    ///< unary
  };
  Kind kind = Kind::Constant;
  // Token and context fields.
  int bit_start = 0, bit_end = 0, byte_start = 0, byte_end = 0, shift = 0;
  bool sign_bit = false, big_endian = false;
  std::int64_t value = 0;                ///< a constant's
  int operand = -1;                      ///< an operand value's index
  const Constructor* constructor = nullptr;  ///< an operand value's constructor
  const Expr* left = nullptr;            ///< a binary's left, a unary's operand
  const Expr* right = nullptr;

  [[nodiscard]] bool is_binary() const { return kind >= Kind::Plus && kind <= Kind::Div; }
  [[nodiscard]] bool is_unary() const { return kind == Kind::Minus || kind == Kind::Not; }
  [[nodiscard]] bool is_field() const { return kind == Kind::TokenField || kind == Kind::ContextField; }
  /// A field's maxValue(): its width in ones.
  [[nodiscard]] std::int64_t max_value() const;
  /// Where a field's value goes in the bytes.
  [[nodiscard]] FieldPlace place() const;
  /// toString, as Java prints it.
  [[nodiscard]] std::string str() const;
};

/// PatternExpression.equals: the same class and equal parts.
[[nodiscard]] bool expr_equals(const Expr& a, const Expr& b);

/// A symbol of the .sla's symbol table, as far as the assembler reads it.
struct Symbol {
  enum class Kind : std::uint8_t { Subtable, VarnodeList, Varnode, ValueMap, Name, Value, Context, Operand, Start, End, Next2, UserOp, Other };
  Kind kind = Kind::Other;
  int id = 0;
  std::string name;
  /// getPatternExpression(): a value symbol's field, a varnode's ConstantValue(0); none for a
  /// table (Java's SleighException).
  const Expr* pattern = nullptr;
  std::vector<std::optional<std::string>> varnodes;  ///< a varnode list's, none where it has `_`
  std::vector<std::string> names;                    ///< a name table's ("\t" for none, as libsla holds it)
  std::vector<std::int64_t> values;                  ///< a value map's
  const Table* table = nullptr;                      ///< a subtable's
};

/// A constructor's operand (OperandSymbol).
struct Operand {
  int index = 0;
  std::string name;
  int symbol_id = 0;
  int rel_offset = 0;
  int offset_base = -1;  ///< -1: the constructor's start
  int min_length = 0;
  const Symbol* defining = nullptr;  ///< getDefiningSymbol (null for a plain field)
  const Expr* expression = nullptr;  ///< getDefiningExpression
};

/// A context change (ContextOp; ContextCommits only keep their place).
struct ContextChange {
  bool op = true;  ///< false: a commit (globalset), which the assembler skips
  ContextOpPlace place;  ///< a commit's: its word and mask (no shift)
  const Expr* expression = nullptr;
  [[nodiscard]] std::string str() const;  ///< ContextOp.toString
};

/// The constructor's export (HandleTpl), as the grammar reads it.
struct Export {
  int handle_index = 0;  ///< getOffsetOperandIndex: 0 where the offset isn't a handle (Q25)
  int size_bits = 0;     ///< getSize()
  const program::AddressSpace* space = nullptr;  ///< getAddressSpace()
};

struct Constructor {
  const Table* table = nullptr;
  int id = 0;
  int min_length = 0;
  int line = 0;
  std::string file;
  std::vector<std::string> pieces;  ///< operands as "\n" + ('A' + index)
  int first_whitespace = -1;
  int flowthru = -1;
  std::vector<Operand> operands;
  std::vector<ContextChange> changes;
  std::optional<Export> exported;

  /// file:line, as error text names it.
  [[nodiscard]] std::string loc() const { return file + ":" + std::to_string(line); }
  /// getOpsPrintOrder: the operands printed after the first whitespace piece, in order.
  [[nodiscard]] std::vector<int> ops_print_order() const;
  /// Constructor.hashCode/compareTo's identity: (table id, constructor id).
  [[nodiscard]] int compare(const Constructor& that) const;
};

/// A DisjointPattern: its instruction and context blocks (getBlock(false) / getBlock(true));
/// nothing where it has none.
struct DisjointPattern {
  std::optional<PatternBlock::Sla> instruction, context;
  [[nodiscard]] const PatternBlock::Sla* block(bool ctx) const { return ctx ? (context ? &*context : nullptr) : (instruction ? &*instruction : nullptr); }
};

/// A subtable: its constructors by id, and its decision tree's (pattern, constructor) pairs in
/// SleighSubtableTraversal order (a node's pairs, then each child's, depth first).
struct Table {
  const Symbol* symbol = nullptr;
  int id = 0;
  std::string name;
  std::vector<Constructor*> constructors;
  struct Pair {
    DisjointPattern pattern;
    const Constructor* constructor = nullptr;
  };
  std::vector<Pair> traversal;
};

/// A memory-mapped register as a label (AssemblyNumericSymbols.languageLabels).
struct LanguageLabel {
  std::string name;
  const program::AddressSpace* space = nullptr;
  std::uint64_t offset = 0;  ///< bytes
};

class Language {
 public:
  /// Reads `sleigh`'s .sla and Geryon's model of the same language. `pspec_defaults` are the
  /// .pspec's <context_data> settings resolved (not the .cspec's, which Java's assembler doesn't
  /// read).
  [[nodiscard]] static Result<std::unique_ptr<Language>> build(const lang::SleighDisassembler& sleigh, const program::AddressFactory& spaces,
                                                               const program::RegisterModel& registers,
                                                               const std::vector<program::ContextDefault>& pspec_defaults);
  /// The language alone (no program): its .sla, .pspec, spaces and registers read as a program
  /// reads them, and kept by the Language.
  [[nodiscard]] static Result<std::unique_ptr<Language>> open(const lang::LanguageDescription& language);

  [[nodiscard]] const std::vector<const Symbol*>& symbols() const { return symbols_; }
  [[nodiscard]] const Table* table(std::string_view name) const;
  /// A table by its subtable symbol's id.
  [[nodiscard]] const Table* table_by_symbol_id(int id) const;
  [[nodiscard]] const std::vector<const Table*>& tables() const { return tables_; }
  [[nodiscard]] const std::vector<LanguageLabel>& labels() const { return labels_; }
  /// The base context register's byte size (getMinimumByteSize), 0 without one.
  [[nodiscard]] int context_bytes() const { return context_bytes_; }
  /// AssemblyDefaultContext: the .pspec's defaults, all of them (no address) or those whose
  /// range holds `offset` in `space`; nothing if two disagree (Java's NPE later, Q18).
  [[nodiscard]] std::optional<PatternBlock> default_context(const program::AddressSpace* space = nullptr, std::optional<std::uint64_t> offset = {}) const;
  [[nodiscard]] const program::AddressSpace* default_space() const { return default_space_; }
  [[nodiscard]] const program::AddressSpace* constant_space() const { return constant_space_; }
  [[nodiscard]] int alignment() const { return alignment_; }
  [[nodiscard]] const lang::SleighDisassembler* disassembler() const { return sleigh_; }

  /// A text dump for comparing with Java's: every symbol, table, constructor and pattern.
  [[nodiscard]] std::string dump() const;

  // Building, for the reader and for tests' hand-built languages.
  Expr* add_expr(Expr e);
  Symbol* add_symbol(Symbol s);
  Table* add_table(Table t);
  Constructor* add_constructor(Constructor c);
  void finish();  ///< symbols in id order, tables by name

 private:
  std::deque<Expr> exprs_;
  std::deque<Symbol> symbol_store_;
  std::deque<Table> table_store_;
  std::deque<Constructor> constructor_store_;
  std::vector<const Symbol*> symbols_;
  std::vector<const Table*> tables_;
  std::map<std::string, const Table*, std::less<>> tables_by_name_;
  std::map<int, const Table*> tables_by_id_;
  std::vector<LanguageLabel> labels_;
  struct Default {
    PatternBlock block;  ///< the field's value in the base register, masked to the field
    const program::AddressSpace* space = nullptr;
    std::uint64_t first = 0, last = 0;
  };
  std::vector<Default> defaults_;
  int context_bytes_ = 0;
  int alignment_ = 1;
  const program::AddressSpace* default_space_ = nullptr;
  const program::AddressSpace* constant_space_ = nullptr;
  const lang::SleighDisassembler* sleigh_ = nullptr;
  std::vector<std::shared_ptr<const void>> owned_;  ///< what open() made for it

 public:
  // For hand-built languages in tests.
  void set_context_bytes(int n) { context_bytes_ = n; }
  void add_default(PatternBlock block) { defaults_.push_back({std::move(block), nullptr, 0, ~std::uint64_t{0}}); }
};

}  // namespace geryon::assembler
