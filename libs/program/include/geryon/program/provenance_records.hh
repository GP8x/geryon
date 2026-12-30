#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::program {

class Program;

/// The user property map of strings in which Geryon keeps what it knows about a program's items,
/// in the program: at an address, a JSON object of records by what each is about.
/// Ghidra keeps the map as any other, moves it with its block and clears it with Clear's
/// properties.
inline constexpr std::string_view kProvenanceMap = "Geryon Provenance";
inline constexpr std::string_view kProvenanceTable = "Property Map - Geryon Provenance";

/// What a record is about, at its address: a symbol's name ("name:<symbol id>"), a function's
/// signature ("signature", at its entry), a variable's name or type ("var:<storage>", at its
/// function's entry), a comment ("comment:eol", "comment:pre", "comment:post", "comment:plate",
/// "comment:repeatable"), the data defined there ("data"), and the note that a name ending in
/// `?` isn't a guess ("plain:<symbol id>").
[[nodiscard]] std::string about_name(std::int64_t symbol);
[[nodiscard]] std::string about_plain(std::int64_t symbol);
[[nodiscard]] std::string about_variable(std::string_view storage);
[[nodiscard]] std::string about_comment(std::string_view kind);

/// What made an item, as it was applied: an AI's change, accepted in review or applied
/// without it. A plain-name note holds only `plain`. A patch's ("patch", at its first byte)
/// holds its length, the bytes before it as hex in `previous`, the hash of the hex of its bytes,
/// who made it (`source`), a note and the time, with an AI's fields if an AI made it.
struct ProvenanceRecord {
  bool ai = false;
  bool reviewed = false;
  std::string hash;  ///< content_hash() of the item as it was applied
  std::string model, profile, client, run, reason, previous, time, reviewer;
  std::string previous_source;  ///< what made the previous value: "default", "analysis", "imported", "user", "ai"
  int confidence = -1;  ///< percent; -1 where none was given
  std::string plain;    ///< the name a plain-name note is of
  std::string source;   ///< a patch's maker: "user", "script", "ai" or "analysis"
  std::string note;     ///< a patch's note
  std::int64_t length = -1;  ///< a patch's, in bytes; -1 where it isn't one

  /// The record as the map keeps it.
  [[nodiscard]] std::string to_json() const;
  /// Read leniently: a value of the wrong kind is left out. None for what isn't a JSON object.
  [[nodiscard]] static std::optional<ProvenanceRecord> from_json(std::string_view text);
};

/// A short, stable hash of an item's content, to tell whether it has been changed since.
[[nodiscard]] std::string content_hash(std::string_view content);
/// What a patch record is about.
inline constexpr std::string_view kAboutPatch = "patch";
/// What a string translation's record is about: its text in StringTranslations.
inline constexpr std::string_view kAboutTranslation = "translation";
/// Bytes as a patch record keeps them: two lowercase hex digits each, nothing between.
[[nodiscard]] std::string hex_bytes(std::span<const std::byte> bytes);
/// The bytes such hex holds; none for what isn't pairs of hex digits.
[[nodiscard]] std::optional<std::vector<std::byte>> bytes_of_hex(std::string_view hex);

/// Every record of a program, kept up to date as the map's rows change.
class ProvenanceRecords {
 public:
  using AtAddress = std::map<std::string, ProvenanceRecord, std::less<>>;

  /// None in the program is none here. A row that isn't a JSON object of records is skipped.
  [[nodiscard]] static Result<ProvenanceRecords> load(const Program& program);
  /// A row of the map changed: what it now holds, none if it's gone.
  void apply(Address at, const std::string* value);
  [[nodiscard]] const ProvenanceRecord* find(Address at, std::string_view about) const;
  [[nodiscard]] const AtAddress* at(Address a) const;
  [[nodiscard]] const std::map<Address, AtAddress>& all() const { return records_; }
  /// Bumped by each change, for what caches what it worked out from them.
  [[nodiscard]] std::uint64_t generation() const { return generation_; }

  /// A row's value parsed: its records by what they're about.
  [[nodiscard]] static std::optional<AtAddress> parse_row(std::string_view text);
  /// A row's value written: the records given.
  [[nodiscard]] static std::string write_row(const AtAddress& records);

 private:
  std::map<Address, AtAddress> records_;
  std::uint64_t generation_ = 0;
};

}  // namespace geryon::program
