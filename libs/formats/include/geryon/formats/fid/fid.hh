#pragma once

// Function ID's data (Ghidra's FunctionID feature): its databases read in place as FidDB
// reads them (the shipped raw .fidbf files and users' packed .fidb ones), the libraries' filter
// (FidFilter), and its hashes: FNV1a64MessageDigest and MessageDigestFidHasher's arithmetic over
// code units the caller describes. What hashes a program's functions and applies the matches is
// the Function ID analyzer's.

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::db {
class Database;
struct TableInfo;
}  // namespace geryon::db

namespace geryon::formats::fid {

/// FNV1a64MessageDigest.
class Fnv1a64 {
 public:
  static constexpr std::uint64_t kOffsetBasis = 0xcbf29ce484222325ULL;
  static constexpr std::uint64_t kPrime = 1099511628211ULL;  // FNV_64_PRIME

  void update(std::uint8_t b) { value_ = (value_ ^ b) * kPrime; }
  void update(std::span<const std::uint8_t> bytes) {
    for (const std::uint8_t b : bytes) update(b);
  }
  /// AbstractMessageDigest.update(int): its four bytes, most significant first.
  void update_int(std::int32_t v);
  /// digestLong: the hash, and back to the offset basis.
  [[nodiscard]] std::int64_t digest_long();
  void reset() { value_ = kOffsetBasis; }

 private:
  std::uint64_t value_ = kOffsetBasis;
};

/// FidHashQuad: the full hash and its code unit count, and the specific hash and the count of
/// the constants it took in.
struct HashQuad {
  std::int16_t code_unit_size = 0;
  std::int64_t full_hash = 0;
  std::int8_t specific_hash_additional_size = 0;
  std::int64_t specific_hash = 0;

  /// FidHashQuadImpl.toString.
  [[nodiscard]] std::string str() const;
  friend bool operator==(const HashQuad&, const HashQuad&) = default;
};

/// FidService's constants.
inline constexpr int kShortHashCodeUnitLength = 4;
inline constexpr int kMediumHashCodeUnitLength = 24;
inline constexpr float kScoreThreshold = 14.6F;
inline constexpr float kMultiNameScoreThreshold = 30.0F;

/// An object of an instruction's operand (Instruction.getOpObjects) as the hasher reads it.
struct OpObject {
  enum class Kind { Scalar, Register, Address, Other };
  Kind kind = Kind::Other;
  std::int64_t value = 0;  ///< a Scalar's getSignedValue, a Register's getOffset
};

/// One operand of an instruction.
struct Operand {
  /// getOperandValueMask; none where the prototype has no masks.
  const std::vector<std::uint8_t>* mask = nullptr;
  std::vector<OpObject> objects;
  bool scalar_type = false;   ///< OperandType.isScalar(getOperandType)
  bool address_type = false;  ///< OperandType.isAddress(getOperandType)
  bool relocated = false;     ///< hasRelocation: a relocation in relocation_range of the mask
};

/// One code unit (an instruction) as MessageDigestFidHasher.hash reads it.
struct CodeUnit {
  /// What Memory.getBytes read of it: `length` bytes, or fewer at the end of initialized memory.
  std::span<const std::uint8_t> bytes;
  int length = 0;  ///< getLength
  bool call = false;  ///< getFlowType().isCall()
  /// getInstructionMask; none where the prototype has no masks (Java's NullPointerException).
  const std::vector<std::uint8_t>* instruction_mask = nullptr;
  std::vector<Operand> operands;
};

/// hasRelocation's range: the code unit's bytes less the operand mask's leading and trailing zero
/// bytes, as offsets from its start, first and last; none where nothing's left. The trailing ones
/// count back from the code unit's last byte, whatever the mask's length.
[[nodiscard]] std::optional<std::pair<int, int>> relocation_range(const std::vector<std::uint8_t>& mask, int length);

/// MessageDigestFidHasher.hash, a code unit at a time. Its buffer outlives each function, as
/// Java's does (a skipper looks at the bytes of a code unit read short).
class Hasher {
 public:
  /// `x86` takes X86InstructionSkipper's patterns: the x86 processor's.
  explicit Hasher(bool x86, int short_code_unit_limit = kShortHashCodeUnitLength);
  /// The start of a function.
  void reset();
  /// Hashes in an instruction. False once there are as many as it takes (Short.MAX_VALUE - 1):
  /// the rest are left out.
  bool add(const CodeUnit& unit);
  /// The quad, or none for fewer code units than the short hash takes.
  [[nodiscard]] std::optional<HashQuad> finish();

 private:
  bool x86_;
  int limit_;
  Fnv1a64 full_, specific_;
  std::vector<std::uint8_t> buffer_;
  int specific_count_ = 0, call_count_ = 0, index_ = -1;
  bool stopped_ = false;
};

/// X86InstructionSkipper.shouldSkip: the NOPs Visual Studio pads with.
[[nodiscard]] bool x86_should_skip(std::span<const std::uint8_t> buffer, int size);

/// A record of the Libraries Table (LibraryRecord).
struct LibraryRecord {
  std::int64_t id = 0;
  std::optional<std::string> family, version, variant, ghidra_version, language_id;
  std::int32_t language_version = 0, language_minor_version = 0;
  std::optional<std::string> metadata;

  /// getGhidraCompilerSpecID: the metadata before any ':'; none for none or nothing.
  [[nodiscard]] std::optional<std::string> compiler_specs() const;
  /// getGhidraSourceLanguageID: the metadata after a ':'; none without one, or nothing after.
  [[nodiscard]] std::optional<std::string> source_languages() const;
  /// toString: "family version variant", a null as "null".
  [[nodiscard]] std::string str() const;
};

/// A record of the Functions Table (FunctionRecord), its strings still by id.
struct FunctionRecord {
  static constexpr int kHasTerminator = 1, kAutoPass = 2, kAutoFail = 4, kForceSpecific = 8, kForceRelation = 16;
  std::int64_t id = 0;
  HashQuad hash;
  std::int64_t library_id = 0, name_id = 0, entry_point = 0, domain_path_id = 0;
  std::int8_t flags = 0;

  [[nodiscard]] bool has_terminator() const { return (flags & kHasTerminator) != 0; }
  [[nodiscard]] bool auto_pass() const { return (flags & kAutoPass) != 0; }
  [[nodiscard]] bool auto_fail() const { return (flags & kAutoFail) != 0; }
  [[nodiscard]] bool force_specific() const { return (flags & kForceSpecific) != 0; }
  [[nodiscard]] bool force_relation() const { return (flags & kForceRelation) != 0; }
};

/// FidDBUtils.generateSuperiorFullHashSmash and generateInferiorFullHashSmash: a function's key
/// times FNV's prime, against the other side's full hash.
[[nodiscard]] std::int64_t hash_smash(std::int64_t key, std::int64_t full_hash);

/// LibrariesTable.VERSION: the only version Ghidra opens.
inline constexpr int kLibrariesVersion = 6;

/// A FidDB opened read-only in place: a raw buffer file (an installed .fidbf, memory-mapped) or
/// a packed database (a user's .fidb, unpacked to an unnamed file). Lookups go through the
/// tables' B-trees, reading only the pages they touch. Safe to read from many threads.
class Database {
 public:
  ~Database();
  Database(const Database&) = delete;
  Database& operator=(const Database&) = delete;

  /// FidDB's constructor: an installed file opens as a raw database file, anything else as a
  /// packed one. The Libraries Table must be at kLibrariesVersion (Java's VersionException, in
  /// its words).
  [[nodiscard]] static Result<std::unique_ptr<Database>> open(const std::filesystem::path& file, bool installed);

  /// getAllLibraries, in key order.
  [[nodiscard]] Result<std::vector<LibraryRecord>> libraries() const;
  /// LibrariesTable.getLibraryByID.
  [[nodiscard]] Result<std::optional<LibraryRecord>> library(std::int64_t id) const;
  /// FunctionsTable.getFunctionRecordsByFullHash: by key, through the full hash's index.
  [[nodiscard]] Result<std::vector<FunctionRecord>> functions_by_full_hash(std::int64_t full_hash) const;
  /// FunctionsTable.getFunctionByID.
  [[nodiscard]] Result<std::optional<FunctionRecord>> function(std::int64_t id) const;
  /// StringsTable.lookupString's value: none for no such string, or a null one.
  [[nodiscard]] Result<std::optional<std::string>> string(std::int64_t id) const;
  /// RelationsTable.getSuperiorFullRelation and getInferiorFullRelation: whether the Superior
  /// (caller to callee) or Inferior (callee to caller) Table holds the smash.
  [[nodiscard]] Result<bool> superior_relation(const FunctionRecord& superior, std::int64_t inferior_full_hash) const;
  [[nodiscard]] Result<bool> inferior_relation(std::int64_t superior_full_hash, const FunctionRecord& inferior) const;
  /// Every function record, in key order (findFunctionsByNameSubstring("") without the names).
  [[nodiscard]] Result<std::vector<FunctionRecord>> functions() const;
  /// Every key of the Superior or the Inferior Table: the smashes, for a dump to resolve.
  [[nodiscard]] Result<std::vector<std::int64_t>> relation_keys(bool superior) const;

 private:
  Database() = default;
  std::unique_ptr<db::Database> db_;
  const db::TableInfo* libraries_ = nullptr;
  const db::TableInfo* strings_ = nullptr;
  const db::TableInfo* functions_ = nullptr;
  const db::TableInfo* superior_ = nullptr;
  const db::TableInfo* inferior_ = nullptr;
};

/// What FidFilter tests a program by (FidProgramID): its language id, compiler spec and source
/// languages; none matches anything.
struct ProgramId {
  std::optional<std::string> language;
  std::optional<std::string> compiler;
  std::optional<std::set<std::string>> sources;
};

/// FidFilter: the languages (by ProcessorSizeComparator: all but the variant), compiler specs and
/// source languages a database's libraries were made for.
class Filter {
 public:
  /// FidFilter(): matches no programs.
  Filter() = default;
  /// FidFilter(FidDB): what the libraries were made for.
  explicit Filter(const std::vector<LibraryRecord>& libraries);
  [[nodiscard]] bool test(const ProgramId& program) const;

 private:
  /// ProcessorSizeComparator's key: whether the id has a ':', and all before the last one (else
  /// the whole id).
  using LanguageKey = std::pair<bool, std::string>;
  [[nodiscard]] static LanguageKey language_key(const std::string& id);
  std::vector<std::pair<LanguageKey, std::set<std::string>>> languages_;  ///< empty set: any spec
  std::optional<std::set<std::string>> sources_;                          ///< none: any source
};

}  // namespace geryon::formats::fid
