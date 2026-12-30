// The Portable Executable's resources as Ghidra's ghidra.app.util.bin.format.pe.resource reads
// them: ResourceDataDirectory's tree of directories, entries, name strings and data entries,
// getResources' list, and VS_VERSION_INFO with its children (the header annotation command's
// markup of them).

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/pe/pe_header.hh"

namespace geryon::formats::pe {

/// ResourceDataEntry (IMAGE_RESOURCE_DATA_ENTRY).
struct ResourceDataEntry {
  std::int32_t offset_to_data = 0, size = 0, code_page = 0, reserved = 0;
};

struct ResourceDirectory;

/// ResourceDirectoryEntry: a valid one (an invalid one ends its directory's entries).
struct ResourceDirectoryEntry {
  bool name_entry = false, first_level = false;
  std::int32_t name = 0, offset_to_data = 0;
  /// IMAGE_RESOURCE_DIR_STRING_U, where the name is one: its length (a short) and its text.
  std::optional<std::pair<std::int16_t, std::string>> string;
  std::shared_ptr<ResourceDirectory> sub;  ///< where the data is a directory
  std::optional<ResourceDataEntry> data;   ///< where it isn't
  [[nodiscard]] int id() const { return name & 0xffff; }
  [[nodiscard]] std::int32_t name_offset() const { return name & 0x7fffffff; }
  [[nodiscard]] std::int32_t offset_to_directory() const { return offset_to_data & 0x7fffffff; }
  /// toString: its string, a predefined type's name at the first level, or its id in hex.
  [[nodiscard]] std::string text() const;
};

/// ResourceDirectory: its entries (none where its index was bad or met before).
struct ResourceDirectory {
  std::vector<ResourceDirectoryEntry> entries;
};

/// ResourceInfo: a resource's RVA, size, name and its type and id from the levels above it.
struct ResourceInfo {
  std::int32_t address = 0, size = 0, type = 0, id = 0;
  std::string name;
};

/// ResourceDataDirectory.parse's tree from the file offset `ptr`, the resource base: each
/// directory read once (directoryMap), a directory nested deeper than Geryon follows (Java's
/// stack would overflow somewhere about there) an IoError like the others that lose the tree.
[[nodiscard]] ResourceDirectory read_resource_tree(const BinaryReader& r, const NtHeader& nt, std::int32_t ptr);

/// ResourceDataDirectory.getResources: every entry's, "Rsrc_" before each name, sorted by type
/// (stably, as Collections.sort is).
[[nodiscard]] std::vector<ResourceInfo> resources_of(const ResourceDirectory& root);

/// VS_VERSION_CHILD.
struct VersionChild {
  std::int64_t relative = 0;  ///< from its parent's start
  std::int16_t size = 0;
  std::optional<std::string> name;
  int name_length = 0;  ///< childName.length(): its UTF-16 units
  std::optional<std::string> data_type;
  int value_alignment = 0;
  std::optional<std::string> value;
  std::optional<std::vector<VersionChild>> children;  ///< none where none were read
  /// getValueRelativeOffset, for a child with a value.
  [[nodiscard]] std::int64_t value_offset() const { return (static_cast<std::int64_t>(name_length) + 1) * 2 + value_alignment + 6; }
};

/// VS_VERSION_INFO: what its toDataType and markup take, and the strings it found by key.
struct VersionInfo {
  int info_length = 0;  ///< info.length(): UTF-16 units
  int alignment = 0;
  std::vector<VersionChild> children;
  std::map<std::string, std::string> values;  ///< getKeys sorts them
};

/// VS_VERSION_INFO(reader, ptr): IoError for what can't be read.
[[nodiscard]] VersionInfo read_version_info(const BinaryReader& r, std::int64_t ptr);

/// BinaryReader.readNextUnicodeString's text at `at` (UTF-16 to its terminator, as UTF-8 with
/// U+FFFD for a lone surrogate) and how many units it read, the terminator among them.
[[nodiscard]] std::pair<std::string, int> utf16_terminated(const BinaryReader& r, std::uint64_t at);
/// readNextUnicodeString(n): n units, as UTF-8.
[[nodiscard]] std::string utf16_fixed(const BinaryReader& r, std::uint64_t at, int units);

}  // namespace geryon::formats::pe
