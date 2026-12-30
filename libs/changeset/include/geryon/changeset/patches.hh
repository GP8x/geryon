#pragma once

// Patches carried between programs and tools: as a ChangeSet of `patch` ops, which
// `geryon-cli changeset apply` or a script applies to another version, or as x64dbg's .1337 file.

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/patches.hh"

namespace geryon::program {
class Program;
}

namespace geryon::changeset {

/// The patches' current bytes as `patch` items, each with its record's note.
[[nodiscard]] ChangeSet patches_changeset(const std::vector<listing::PatchRow>& rows, std::string label);
/// The patches as an x64dbg .1337 file: ">NAME", then "NUMBER:OLD->NEW" a changed byte, the number
/// from the image base (`rva`, as x64dbg writes it) or the offset in the file, as wide as a
/// pointer. A byte with no such number is left out and named in `left_out`.
[[nodiscard]] std::string patches_1337(const program::Program& program, const std::vector<listing::PatchRow>& rows, bool rva,
                                       std::vector<std::string>* left_out = nullptr);

struct Entry1337 {
  std::uint64_t number = 0;
  std::uint8_t old_byte = 0, new_byte = 0;
};
/// A .1337 file read: its entries by module (none for those before any ">module" line).
[[nodiscard]] Result<std::map<std::string, std::vector<Entry1337>>> read_1337(const std::string& text);
/// Whether text looks like a .1337 file rather than a ChangeSet.
[[nodiscard]] bool looks_like_1337(const std::string& text);
/// A .1337 file as `patch` items for a program: its module's entries (the only one's, or the
/// program's by name), each byte checked to be the file's old one (or already the new one) unless
/// `force`, in runs of consecutive bytes, each with `note`.
[[nodiscard]] Result<ChangeSet> changeset_from_1337(const program::Program& program, const std::string& text, bool rva, bool force, const std::string& note,
                                                    std::string label);

}  // namespace geryon::changeset
