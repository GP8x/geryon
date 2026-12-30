#pragma once

// Ghidra's assembler, ported: the public face. A line of assembly becomes
// the bytes Ghidra's SleighAssembler gives for it, for any SLEIGH language, or the reasons it
// can't (Java's syntax, semantic and selection errors, or what Java gives up on).

#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/asm/context_graph.hh"
#include "geryon/asm/grammar.hh"
#include "geryon/asm/parser.hh"
#include "geryon/asm/resolver.hh"

namespace geryon::lang {
struct LanguageDescription;
}
namespace geryon::program {
class Program;
class ProgramContext;
}  // namespace geryon::program

namespace geryon::assembler {

/// Why a line isn't assembled.
struct Failure {
  /// AssemblySyntaxException, AssemblySemanticException, AssemblySelectionError, AssemblyError,
  /// or the class of what Java would throw from deeper in (an abort, kept a refusal),
  /// or LimitExceeded (Geryon's caps).
  std::string kind;
  std::string message;
  /// Syntax: each parse's error, sorted and once each; semantic: each error record's text, sorted
  /// and once each (the exceptions' TreeSets).
  std::vector<std::string> errors;
};

class Assembler;

/// What a program gives the assembler at an address (Java's assembler bound to a program): its
/// labels, functions and equates, and its disassembly context there, filled (the language's
/// default where it stores none).
struct ProgramSetting {
  NumericSymbols symbols;
  std::optional<PatternBlock> context;
};
[[nodiscard]] ProgramSetting program_setting(const Assembler& assembler, const program::Program& program, const program::SymbolTable& symbols,
                                             const program::ProgramContext& context, std::uint64_t at_offset, const program::AddressSpace* space);
/// The disassembly context alone (ProgramSetting's).
[[nodiscard]] std::optional<PatternBlock> program_context(const Assembler& assembler, const program::Program& program, const program::ProgramContext& context,
                                                          std::uint64_t at_offset, const program::AddressSpace* space);

/// An encoding the wildcard assembler gives, as a search wants it: its bytes, the bits it leaves
/// open (its wildcards', mostly) unmasked; the context it needs; each wildcard's value where one
/// was chosen (a register, a number from a range), in the order of the line.
struct WildEncoding {
  std::vector<std::uint8_t> value, mask;
  PatternBlock context;
  std::vector<std::pair<std::string, std::string>> choices;
};
/// resolve_wild's patterns records as encodings, each once (by its bytes, mask and context), in
/// their order.
[[nodiscard]] std::vector<WildEncoding> wild_encodings(const Results& results);

class Assembler {
 public:
  /// The grammar, parser and context graph for a language (about a second for x86-64). `wild`:
  /// the wildcard assembler (WildSleighAssemblerBuilder), which also reads the language's input
  /// contexts.
  [[nodiscard]] static Result<std::unique_ptr<Assembler>> build(std::shared_ptr<const Language> language, bool wild = false);
  /// The language's assembler, built once in the process and kept: waiting for it.
  [[nodiscard]] static Result<std::shared_ptr<const Assembler>> for_language(const lang::LanguageDescription& language, bool wild = false);
  /// The same without waiting: nothing while it's being built on a worker thread (which this starts).
  [[nodiscard]] static std::optional<Result<std::shared_ptr<const Assembler>>> try_for_language(const lang::LanguageDescription& language, bool wild = false);

  [[nodiscard]] const Language& language() const { return *language_; }
  [[nodiscard]] bool wild() const { return grammar_->wild(); }
  /// InputContextScraper.scrapeInputContexts: the contexts constructors ask for of bits no
  /// constructor commits, in the HashSet's order (the wildcard assembler's).
  [[nodiscard]] const std::vector<PatternBlock>& input_contexts() const { return input_contexts_; }
  [[nodiscard]] const Grammar& grammar() const { return *grammar_; }
  [[nodiscard]] const Parser& parser() const { return *parser_; }

  /// AssemblyDefaultContext.getDefaultAt(at), filled: the .pspec's defaults there; nothing where
  /// two disagree (Java's NullPointerException).
  [[nodiscard]] std::optional<PatternBlock> default_context(std::uint64_t at) const;

  /// parseLine.
  [[nodiscard]] std::expected<std::vector<ParseResult>, Failure> parse(std::string_view line, const NumericSymbols& symbols) const;
  /// resolveLine at a byte offset in the default space under a full context.
  [[nodiscard]] std::expected<Results, Failure> resolve(std::uint64_t at, std::string_view line, const PatternBlock& context, const NumericSymbols& symbols) const;

  struct Encoding {
    std::vector<std::uint8_t> bytes;
    PatternBlock context;  ///< what the encoding needs of the context
    Res record;
  };
  /// The selector's encodings, best first: by length, then by their bytes as signed (Q2); ties
  /// in the results' order.
  [[nodiscard]] static std::vector<Res> choices(const Results& results);
  /// assembleLine: the first choice's bytes, as Java checks it.
  [[nodiscard]] std::expected<Encoding, Failure> assemble(std::uint64_t at, std::string_view line, const PatternBlock& context, const NumericSymbols& symbols) const;
  /// The wildcard assembler's encodings of a line with wildcards in backticks (`Q1`, `Q1[..]`,
  /// `Q1[0..7]`, `Q1/regex`, `!Q1` for a whole table's worth): parseLine, then resolveTree of each
  /// accepted parse as Ghidra's scripts call it, under each input context with `context` assigned
  /// over it, each record given that context (absorbWithContext). `context` none: the language's
  /// default at `at`, as it is (getContextAt without a program). Each patterns record's op_info
  /// says where each wildcard's bits are. A wild assembler's only.
  /// `stop` set from another thread: it gives up soon after, failing "Canceled".
  [[nodiscard]] std::expected<Results, Failure> resolve_wild(std::uint64_t at, std::string_view line, std::optional<PatternBlock> context,
                                                             const NumericSymbols& symbols, const std::atomic<bool>* stop = nullptr) const;
  /// Completions of a partial line: where each parse stops, the suggestions that extend what's
  /// left of the line put in its place, as whole lines, sorted.
  [[nodiscard]] std::vector<std::string> suggestions(std::string_view partial, const NumericSymbols& symbols) const;

 private:
  std::shared_ptr<const Language> language_;
  std::unique_ptr<Grammar> grammar_;
  std::unique_ptr<Parser> parser_;
  std::unique_ptr<ContextGraph> graph_;
  std::vector<PatternBlock> input_contexts_;
  mutable std::mutex mutex_;  ///< the language's disassembler is used to check encodings
};

}  // namespace geryon::assembler
