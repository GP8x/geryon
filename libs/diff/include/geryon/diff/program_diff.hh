#pragma once

// Program Diff: where two programs differ, kind by kind, as Ghidra's ProgramDiff
// finds it (getDifferences with a ProgramDiffFilter of each kind): their bytes, code units
// (instructions, defined data and the context register), comments of each kind, references,
// equates, labels, functions, bookmarks, user properties, function tags, the source map and the
// other registers' values. Where the two programs are at the same addresses (Ghidra's alignment),
// at addresses an image base apart, or in memory blocks matched by name (Geryon's besides), the
// differences are in the first program's addresses.

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
struct Function;
struct Reference;
struct Symbol;
struct VarType;
struct Variable;
}

namespace geryon::diff {

/// ProgramDiffFilter's primary types, in its bit order.
enum class DiffKind : std::uint8_t {
  ProgramContext,
  Bytes,
  CodeUnits,
  EolComments,
  PreComments,
  PostComments,
  PlateComments,
  RepeatableComments,
  References,
  Equates,
  Labels,
  Functions,
  Bookmarks,
  Properties,
  FunctionTags,
  SourceMap,
};
inline constexpr int kDiffKinds = 16;
/// Its name, as the CLI, scripts and settings say it: "program_context", "bytes", "code_units",
/// "eol_comments" … "source_map".
[[nodiscard]] std::string_view diff_kind_id(DiffKind kind);
[[nodiscard]] std::optional<DiffKind> diff_kind_named(std::string_view id);
/// Ghidra's name for it (ProgramDiffFilter.typeToName).
[[nodiscard]] std::string_view diff_kind_ghidra_name(DiffKind kind);

/// How the second program's addresses meet the first's.
enum class DiffAlign : std::uint8_t {
  Same,       ///< the same addresses (Ghidra's): spaces by name, offsets as they are
  ImageBase,  ///< the default space's offsets moved by the difference of the image bases
  Blocks,     ///< memory blocks matched by name (and file offset, where both have one)
};

/// A translation of the second program's addresses to the first's and back: none where an address
/// has no counterpart.
class AddressMap {
 public:
  [[nodiscard]] static Result<AddressMap> make(const program::Program& a, const program::Program& b, DiffAlign align);
  [[nodiscard]] std::optional<program::Address> to_a(program::Address in_b) const;
  [[nodiscard]] std::optional<program::Address> to_b(program::Address in_a) const;
  /// A set of one program's addresses as the other's, what has no counterpart left out.
  [[nodiscard]] program::AddressSet set_to_a(const program::AddressSet& in_b) const;
  [[nodiscard]] program::AddressSet set_to_b(const program::AddressSet& in_a) const;
  [[nodiscard]] DiffAlign align() const { return align_; }

 private:
  struct Span {
    program::Address a, b;  ///< where it starts in each
    std::uint64_t length = 0;
  };
  [[nodiscard]] std::optional<program::Address> across(program::Address at, bool from_b) const;
  [[nodiscard]] program::AddressSet set_across(const program::AddressSet& set, bool from_b) const;
  const program::Program* a_ = nullptr;
  const program::Program* b_ = nullptr;
  DiffAlign align_ = DiffAlign::Same;
  std::int64_t delta_ = 0;  ///< ImageBase: b's default-space offset + delta = a's
  std::vector<Span> spans_;  ///< Blocks: by a's start
};

struct ProgramDiffOptions {
  DiffAlign align = DiffAlign::Same;
  /// The kinds to find; none: all of them.
  std::vector<DiffKind> kinds;
  /// The first program's addresses to look at; none: all.
  std::optional<program::AddressSet> within;
  /// Geryon's own property maps (Geryon Provenance, Geryon Overwritten, Geryon Decompiler
  /// Options) as Properties differences too. Off: each record travels with what it's about.
  bool geryon_maps = false;
};

struct ProgramDiff {
  /// Each kind's differences, in the first program's addresses (an address only the second has,
  /// as the first would have it).
  std::array<program::AddressSet, kDiffKinds> kinds;
  std::array<bool, kDiffKinds> found{};  ///< which kinds were looked for
  program::AddressSet in_common;  ///< memory both have
  program::AddressSet only_a;     ///< memory only the first has
  program::AddressSet only_b;     ///< memory only the second has, as the first's addresses
  std::string warning;            ///< "Program Context Registers don't match …", where so
  [[nodiscard]] const program::AddressSet& of(DiffKind kind) const { return kinds[static_cast<std::size_t>(kind)]; }
  /// Every kind's differences together.
  [[nodiscard]] program::AddressSet all() const;
};

/// Ghidra's equivalence tests between a thing of `a` and one of `b` (ProgramDiff's static
/// equivalentFunctions, equivalentSymbols and equivalentReferences, VariableDB.equals, and the
/// types' isEquivalent), `b`'s addresses as `a`'s: what Apply asks before it changes a thing.
class Equivalence {
 public:
  Equivalence(listing::ListingModel& a, listing::ListingModel& b, const AddressMap& map);
  ~Equivalence();
  Equivalence(const Equivalence&) = delete;
  Equivalence& operator=(const Equivalence&) = delete;
  [[nodiscard]] bool functions(const program::Function& x, const program::Function& y);
  /// VariableDB.equals: a parameter's ordinal or a local's first use, name, comment, type, and the
  /// storage where `check_storage`.
  [[nodiscard]] bool variables(const program::Variable& x, const program::Variable& y, bool parameter, bool check_storage);
  [[nodiscard]] bool var_types(const program::VarType& x, const program::VarType& y);
  /// a's type `x`.isEquivalent(b's `y`).
  [[nodiscard]] bool types(std::int64_t x, std::int64_t y);
  [[nodiscard]] bool symbols(const program::Symbol* x, const program::Symbol* y);
  [[nodiscard]] bool references(const program::Reference& x, const program::Reference& y);
  /// ExternalLocation.isEquivalent of the locations at two EXTERNAL addresses.
  [[nodiscard]] bool external_locations(program::Address x, program::Address y);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

/// Where `a` and `b` differ. Fails where their address spaces don't agree
/// (ProgramMemoryComparator.similarPrograms); `stop` as correlate's.
[[nodiscard]] Result<ProgramDiff> diff_programs(listing::ListingModel& a, listing::ListingModel& b, const ProgramDiffOptions& options = {},
                                                const std::function<bool()>& stop = {});

}  // namespace geryon::diff
