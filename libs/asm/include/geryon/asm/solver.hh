#pragma once

// Solving pattern expressions for the bits that give a value: Ghidra's RecursiveDescentSolver and
// its per-class solvers, ported with their catch sites, so what Java turns into an error record, a
// guess's next try, a backfill or an abort is the same here.

#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "geryon/asm/records.hh"

namespace geryon::assembler {

/// The symbols' values (inst_start, inst_next, inst_next2), as word offsets.
using Vals = std::map<std::string, std::int64_t, std::less<>>;

/// DefaultSolverHint: what a guessing solver is already guessing.
namespace hint {
inline constexpr unsigned kRepetition = 1, kCircularShift = 2, kLeftShift = 4, kRightShift = 8;
}

/// solve: a patterns record (the encoded fields), an error record, or NeedsBackfill thrown.
[[nodiscard]] Res solve(const Expr* exp, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description);
/// getValue: nothing where it can't be known yet (Java's null).
[[nodiscard]] std::optional<MaskedLong> expr_value(const Expr* exp, const Vals& vals, const Res& cur);
[[nodiscard]] int instruction_length(const Expr* exp);
[[nodiscard]] MaskedLong value_for_resolution(const Expr* exp, const Vals& vals, const Res& rc);

/// factory.solveOrBackfill: a backfill record where a symbol isn't known yet.
[[nodiscard]] Res solve_or_backfill(const Expr* exp, const MaskedLong& goal, const Vals& vals, const Res& cur, const std::string& description);
/// The goal masked to `bits` (all of it for 0 or 64 and more).
[[nodiscard]] Res solve_or_backfill(const Expr* exp, std::int64_t goal, int bits, const Vals& vals, const Res& cur, const std::string& description);

/// OperandValueSolver.getDefiningExpression: the operand's expression, else its symbol's (a
/// table's throws SleighException).
[[nodiscard]] const Expr* defining_expression(const Operand& sym);
/// AbstractAssemblyTreeResolver.computeOffset: by minimum lengths.
[[nodiscard]] int compute_offset(const Operand& sym, const Constructor& cons);

}  // namespace geryon::assembler
