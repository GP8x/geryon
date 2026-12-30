#pragma once

// AppleSingle and AppleDouble files as Ghidra's ghidra.app.util.bin.format.macos reads them
// (asd, rm and cfm): the header and its entry descriptors, a resource fork's header and map with
// its name list, types and reference lists, and a 'cfrg' resource's code fragments. Read
// big-endian; values are kept as Java holds them (shorts and ints signed).

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::apple {

/// MacException: not an AppleSingle or AppleDouble file.
class MacError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// Java's index errors, by their class's full name ("java.lang.ArrayIndexOutOfBoundsException"),
/// with its message.
class IndexError : public std::runtime_error {
 public:
  IndexError(std::string java_class, const std::string& message) : std::runtime_error(message), java_class_(std::move(java_class)) {}
  [[nodiscard]] const std::string& java_class() const { return java_class_; }

 private:
  std::string java_class_;
};

constexpr std::int32_t kSingleMagic = 0x00051600, kDoubleMagic = 0x00051607;
constexpr std::int32_t kEntryResourceFork = 2;
constexpr std::int32_t kTypeCfrg = 0x63667267;  // 'cfrg'

/// ReferenceListEntry.
struct ReferenceListEntry {
  std::int16_t id = 0, name_offset = 0;
  std::int8_t attributes = 0;
  std::int32_t data_offset = 0, handle = 0;
  std::optional<std::string> name;  ///< the map's name at name_offset, none for -1 or none there
};

/// CFragResourceMember: the enums by their ordinal.
struct CFragMember {
  std::string architecture;
  std::int16_t reserved_a = 0;
  std::int8_t reserved_b = 0, update_level = 0;
  std::int32_t current_version = 0, old_def_version = 0, app_stack_size = 0;
  std::int16_t app_subdir_id = 0;
  int usage = 0, where = 0;
  std::int32_t offset = 0, length = 0, space_id = 0;
  std::int16_t where_reserved = 0, extension_count = 0, member_size = 0;
  std::string name;
};

/// CFragResource.
struct CFragResource {
  std::int32_t version = 0, member_count = 0;
  std::vector<CFragMember> members;
};

/// ResourceType.
struct ResourceType {
  std::int32_t type = 0;
  std::array<std::uint8_t, 4> type_bytes{};
  std::int16_t number_of_resources = 0, offset_to_reference_list = 0;
  std::vector<ReferenceListEntry> references;
  std::optional<CFragResource> cfrag;  ///< a 'cfrg' type's resource object

  /// isAscii: every byte of the type printable.
  [[nodiscard]] bool is_ascii() const;
  /// getTypeAsString: the bytes, or 0x and the type in hex.
  [[nodiscard]] std::string type_string() const;
};

/// ResourceMap.
struct ResourceMap {
  std::int64_t start = 0;  ///< _mapStartIndex
  std::int32_t handle_to_next = 0;
  std::int16_t file_reference = 0, attributes = 0, type_list_offset = 0, name_list_offset = 0, number_of_types = 0;
  std::vector<ResourceType> types;
  std::map<std::int16_t, std::string> names;  ///< by offset from the name list's start
};

/// ResourceHeader.
struct ResourceHeader {
  std::int32_t data_offset = 0, map_offset = 0, data_length = 0, map_length = 0;
  ResourceMap map;
};

/// EntryDescriptor, with its entry (a resource fork's header).
struct EntryDescriptor {
  std::int32_t id = 0, offset = 0, length = 0;
  std::optional<ResourceHeader> resource;
};

/// AppleSingleDouble.
struct AppleSingleDouble {
  std::int32_t magic = 0, version = 0;
  std::int16_t number_of_entries = 0;
  std::vector<EntryDescriptor> entries;
};

/// new AppleSingleDouble(provider): MacError for a magic it isn't, IoError for what can't be read
/// (and CFragResource's reserved fields), IndexError for an enum or list index Java's runs past.
[[nodiscard]] AppleSingleDouble read_apple_single_double(const ByteProvider& provider);

/// EntryDescriptorID.convertEntryIdToName.
[[nodiscard]] std::string entry_name(std::int32_t id);

}  // namespace geryon::formats::apple
