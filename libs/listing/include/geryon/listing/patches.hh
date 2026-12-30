#pragma once

// The Patches panel's rows: what's patched, worked out from the program rather than kept
// beside it. Each file bytes' current bytes against its original ones, where the current layer
// has bytes of its own, less what applied relocations changed (as Ghidra's Original File exporter
// puts those back), each joined to the patch record that explains it; and the recorded patches
// in memory without file bytes.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/provenance_records.hh"

namespace geryon::listing {

class ListingModel;

struct PatchRow {
  program::Address address;  ///< its first byte
  std::uint64_t length = 0;
  /// Where its first byte is in the file it was imported from, with the file's name, if it's in
  /// file bytes.
  std::optional<std::uint64_t> file_offset;
  std::string file;
  /// What was there before: a record's previous bytes, else the file's original ones.
  std::vector<std::byte> original;
  std::vector<std::byte> current;
  /// Its record, none for a change no record explains ("unrecorded").
  std::optional<program::ProvenanceRecord> record;
  /// The record's bytes aren't the ones there now: something changed them since.
  bool changed_since = false;
};

struct PatchQuery {
  bool recorded = true, unrecorded = true;
  std::size_t max = 100000;  ///< rows at most
};

struct Patches {
  std::vector<PatchRow> rows;  ///< in address order
  bool more = false;           ///< past `max`
};

[[nodiscard]] Result<Patches> find_patches(const ListingModel& model, const PatchQuery& query = {});

/// What `bytes` at `at` read as where there's code now: the instructions from the one holding
/// `at` until past the bytes (at most `most`), "; " between; nothing where there's no code.
[[nodiscard]] std::string code_text(ListingModel& model, program::Address at, std::span<const std::byte> bytes, int most = 4);

}  // namespace geryon::listing
