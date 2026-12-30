#pragma once

// Create Offset References (OffsetTablePlugin): a table of offsets made data, each pointing to
// base + its value, as one ChangeSet. Ghidra's choices (a base address, the entries' size,
// signed) and Geryon's (each entry's own address or the image base as the base, a scale, the
// targets disassembled).

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::changeset {

struct OffsetTableQuery {
  program::AddressSet within;  ///< the table: whole entries from each range's start
  int size = 4;                ///< 1, 2, 4 or 8 bytes an entry: byte, word, dword, qword
  bool is_signed = true;
  /// What a value is added to: an address (Ghidra's, the selection's start by default), each
  /// entry's own address, or the image base.
  enum class Base { Address, Entry, ImageBase } base_kind = Base::Address;
  program::Address base;
  std::int64_t scale = 1;  ///< what a value is multiplied by first (ARM's TBH halfwords: 2)
  bool disassemble_targets = false;
};

struct OffsetEntry {
  program::Address at;
  std::int64_t value = 0;
  std::optional<program::Address> target;  ///< none where base + value runs off the space
  bool in_memory = false;                  ///< the target is in a memory block
};

/// The entries the table would have, read from memory as it is.
[[nodiscard]] Result<std::vector<OffsetEntry>> offset_entries(const listing::ListingModel& model, const OffsetTableQuery& query);
/// The ChangeSet that makes it: each range cleared, each entry data with a USER_DEFINED DATA
/// reference from operand 0 to its target, primary; the targets disassembled if asked.
[[nodiscard]] Result<ChangeSet> offset_table_changeset(const listing::ListingModel& model, const OffsetTableQuery& query,
                                                       std::string label = "Create Offset References");

}  // namespace geryon::changeset
