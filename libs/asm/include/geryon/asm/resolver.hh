#pragma once

// Turning a parse tree into encodings: Ghidra's AssemblyTreeResolver.
// Prototypes are generated top-down (one constructor for every branch and hidden table, each
// operand's byte shift, constructors whose patterns can't match pruned), then each resolves
// bottom-up and right to left (operands solved, context changes undone, patterns applied), then
// the post-filters run (the input context, inst_next backfills, forbids, and a disassembly of
// each encoding compared with what was assembled).

#include <atomic>
#include <cstdint>
#include <functional>

#include "geryon/asm/grammar.hh"
#include "geryon/asm/parser.hh"
#include "geryon/asm/solver.hh"

namespace geryon::assembler {

// AssemblyConstructorSemantic's context changes.
/// solveContextChanges: the constructor's context writes undone, last first.
[[nodiscard]] Res solve_context_changes(const Semantic& sem, Res res, const Vals& vals);
/// applyContextChangesForward: the writes done, as disassembly would.
[[nodiscard]] Res apply_context_changes_forward(const Semantic& sem, const Vals& vals, Res from_left);
/// The record's forbids translated into the constructor's context frame.
[[nodiscard]] Res solve_context_changes_for_forbids(const Res& r, const Semantic& sem, const Vals& vals);
/// DefaultAssemblyResolvedPatterns.backfill: the deferred solves that can now be done.
[[nodiscard]] Res backfill_all(const Res& r, const Vals& vals);

class ContextGraph;

struct ResolveSetup {
  const Language* language = nullptr;
  const Grammar* grammar = nullptr;
  std::uint64_t at = 0;             ///< the instruction's byte offset in the default space
  PatternBlock context;             ///< the input context, as given (it's filled)
  const ContextGraph* graph = nullptr;  ///< prefixes; none: root recursions aren't applied
  std::size_t limit = 200'000;      ///< prototypes and records at most
  /// Set from another thread: the resolution gives up soon after (a "Canceled" JavaError).
  const std::atomic<bool>* stop = nullptr;
};

/// AssemblyTreeResolver.resolve: one tree's encodings, then its generation and resolution errors.
/// Throws JavaThrowable where Java's resolver aborts.
[[nodiscard]] Results resolve_tree(const ResolveSetup& setup, const Node& tree);

/// resolveLine: the line parsed, each accepted tree resolved and each syntax error kept as a
/// "Parsing" error record, in the parser's order. No accepted parse: Java's
/// AssemblySyntaxException (thrown, its class "AssemblySyntaxException").
[[nodiscard]] Results resolve_line(const ResolveSetup& setup, const Parser& parser, const NumericSymbols& symbols, std::u16string_view line);

}  // namespace geryon::assembler
