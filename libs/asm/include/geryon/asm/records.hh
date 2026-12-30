#pragma once

// The assembler's resolutions: a successful, possibly partial encoding
// (DefaultAssemblyResolvedPatterns), an error (DefaultAssemblyResolvedError) and a deferred solve
// (DefaultAssemblyResolvedBackfill). Immutable and shared, as Java's are; every operation makes a
// new record, copying what Java's builders copy. Equality, hashes and text are Java's, since they
// decide which results merge.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "geryon/asm/java.hh"
#include "geryon/asm/masked_long.hh"
#include "geryon/asm/model.hh"
#include "geryon/asm/pattern_block.hh"

namespace geryon::assembler {

struct Resolution;
using Res = std::shared_ptr<const Resolution>;

/// WildOperandInfo (the wildcard assembler): where a wildcard's bits are in an encoding,
/// the expression that gives its value from them, and the value chosen for it if one was.
struct WildInfo {
  std::string wildcard;
  std::vector<const Constructor*> path;  ///< the constructors down to it (AssemblyConstructorSemantic's)
  PatternBlock location;
  const Expr* expression = nullptr;
  /// A number (a map's key, a range's value) or a name (a register); none for a free wildcard.
  std::optional<std::variant<std::int64_t, std::string>> choice;
  /// The record's equals: the expressions by value (PatternExpression.equals: two operands bound to
  /// patternless symbols each have a ConstantValue 0 of their own, and those are equal), the path's
  /// semantics by identity.
  friend bool operator==(const WildInfo& a, const WildInfo& b) {
    const bool same_expression = a.expression == b.expression || (a.expression != nullptr && b.expression != nullptr && expr_equals(*a.expression, *b.expression));
    return a.wildcard == b.wildcard && a.path == b.path && a.location.equals(b.location) && same_expression && a.choice == b.choice;
  }
  /// The record's toString: WildOperandInfo[wildcard=…, path=[…], location=…, expression=…, choice=…].
  [[nodiscard]] std::string str() const;
  [[nodiscard]] std::int32_t hash() const;
};

struct Resolution {
  enum class Kind : std::uint8_t { Patterns, Error, Backfill };
  Kind kind = Kind::Patterns;
  std::string description;
  std::vector<Res> children;
  Res right;
  // Patterns.
  const Constructor* cons = nullptr;
  PatternBlock ins, ctx;
  std::vector<Res> backfills;  ///< a set of backfill records by identity, in insertion order
  std::vector<Res> forbids;    ///< a set of patterns records (Java's hash and equality), in insertion order
  /// The wildcard assembler's (DefaultWildAssemblyResolvedPatterns): every patterns record its
  /// factory makes is one, which shows in its text ("WILD:") and hash.
  bool wild = false;
  std::vector<WildInfo> op_info;  ///< a set, in insertion order
  // Error.
  std::string error;
  // Backfill.
  const Expr* exp = nullptr;
  MaskedLong goal;
  int inslen = 0, offset = 0;

  [[nodiscard]] bool is_error() const { return kind == Kind::Error; }
  [[nodiscard]] bool is_backfill() const { return kind == Kind::Backfill; }
  [[nodiscard]] bool is_patterns() const { return kind == Kind::Patterns; }
  /// hashCode: Java's for patterns (blocks' representation, the sets' sums) and errors (the
  /// error's string); a backfill's is its content's, as Java's but with a fixed stand-in for
  /// Class.hashCode().
  [[nodiscard]] std::int32_t hash() const;
  /// lineToString.
  [[nodiscard]] std::string line() const;
  /// toString(indent): the line, then the children (and a patterns record's backfills and
  /// forbids) indented two more.
  [[nodiscard]] std::string str(const std::string& indent = {}) const;
  /// dumpConstructorTree: file:line and the children's trees; nothing without a constructor.
  [[nodiscard]] std::optional<std::string> constructor_tree() const;
  /// getInstructionLength.
  [[nodiscard]] int instruction_length() const;
  /// getDefinedInstructionLength.
  [[nodiscard]] int defined_instruction_length() const;
  [[nodiscard]] int specificity() const { return ins.specificity() + ctx.specificity(); }
  /// After a copy is changed: its hash is worked out again.
  void forget_hash() { hash_.reset(); }

 private:
  mutable std::optional<std::int32_t> hash_;
};

/// equals: patterns by blocks (semantic) and sets; errors by their strings; backfills by identity.
[[nodiscard]] bool resolution_equals(const Res& a, const Res& b);

struct ResHash {
  std::int32_t operator()(const Res& r) const { return r->hash(); }
};
struct ResEqual {
  bool operator()(const Res& a, const Res& b) const { return resolution_equals(a, b); }
};
/// AssemblyResolutionResults: insertion order, Java's dedupe.
using Results = JavaLinkedSet<Res, ResHash, ResEqual>;

/// What the factory and the records' operations make (AbstractAssemblyResolutionFactory and
/// DefaultAssemblyResolvedPatterns' builders).
namespace rec {

/// While one lives, the records the factory makes are the wildcard assembler's (the thread's).
class WildScope {
 public:
  explicit WildScope(bool on);
  ~WildScope();
  WildScope(const WildScope&) = delete;
  WildScope& operator=(const WildScope&) = delete;

 private:
  bool before_;
};
/// Whether the factory makes the wildcard assembler's records now.
[[nodiscard]] bool wild_records();
/// withWildInfo: a copy with one more operand info.
[[nodiscard]] Res with_wild_info(const Res& r, WildInfo info);
[[nodiscard]] Res nop(std::string description, std::vector<Res> children = {}, Res right = {});
[[nodiscard]] Res error(std::string error, std::string description, std::vector<Res> children = {}, Res right = {});
/// factory.error(msg, res): `res`'s description, children and right.
[[nodiscard]] Res error_from(std::string error, const Res& res);
[[nodiscard]] Res backfill(const Expr* exp, MaskedLong goal, int inslen, std::string description);
[[nodiscard]] Res instr_only(PatternBlock ins, std::string description);
[[nodiscard]] Res context_only(PatternBlock ctx, std::string description);
/// fromPattern: nothing for an always-false block reads as nop (Q14).
[[nodiscard]] Res from_pattern(const DisjointPattern& pattern, int min_len, std::string description, const Constructor* cons);

/// shift: a patterns record's instruction and its backfills and forbids; an error is itself; a
/// backfill a new one further along.
[[nodiscard]] Res shift(const Res& r, int amount);
[[nodiscard]] Res truncate(const Res& r, int amount);
/// Both blocks combined, the sets joined; nothing if they conflict. This record's description,
/// constructor, children and right.
[[nodiscard]] Res combine(const Res& r, const Res& that);
[[nodiscard]] Res combine_backfill(const Res& r, const Res& bf);
[[nodiscard]] Res combine_less_backfill(const Res& r, const Res& that, const Res& bf);
/// withForbids: the record's set copied, then `more` added in the order given (a set's: its order).
[[nodiscard]] Res with_forbids(const Res& r, const std::vector<Res>& more);
[[nodiscard]] Res with_description(const Res& r, std::string description);
[[nodiscard]] Res with_constructor(const Res& r, const Constructor* cons);
[[nodiscard]] Res with_context(const Res& r, PatternBlock ctx);
/// withRight: a patterns or error record with another right (a backfill's: AssertionError).
[[nodiscard]] Res with_right(const Res& r, Res right);
[[nodiscard]] Res write_context_op(const Res& r, const ContextOpPlace& cop, const MaskedLong& val);
[[nodiscard]] Res mask_out(const Res& r, const ContextOpPlace& cop);
[[nodiscard]] Res nop_left_sibling(const Res& r);
/// parent: the first `n` of [this, right, right.right, …] become the children, the next the
/// right (IndexOutOfBoundsException past the chain). An error's: all of the chain as children.
[[nodiscard]] Res parent(const Res& r, std::string description, int n);
/// checkNotForbidden: an error if a forbid matches; else the forbids that can still combine.
[[nodiscard]] Res check_not_forbidden(const Res& r);
[[nodiscard]] bool bits_equal(const Res& a, const Res& b);
/// A record's forbids in Java's HashSet order.
[[nodiscard]] std::vector<Res> forbids_in_order(const Res& r);

}  // namespace rec

}  // namespace geryon::assembler
