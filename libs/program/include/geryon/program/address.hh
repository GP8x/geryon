#pragma once

#include <compare>
#include <map>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/sleigh.hh"

namespace geryon::db {
class Database;
}

namespace geryon::program {

/// Ghidra's address space types (AddressSpace.TYPE_*), which are part of space IDs.
enum class SpaceType : int {
  Constant = 0,
  Ram = 1,
  Code = 2,
  Unique = 3,
  Register = 4,
  Stack = 5,
  Join = 6,
  Other = 7,
  Symbol = 9,
  External = 10,
  Variable = 11,
  Deleted = 13,
  Unknown = 14,
  None = 15,
};

/// An address space as a Ghidra program's address factory holds it (ProgramAddressFactory):
/// the language's Sleigh spaces, Ghidra's own OTHER, EXTERNAL, VARIABLE, HASH and stack
/// spaces, and the program's overlays.
struct AddressSpace {
  std::string name;
  SpaceType type = SpaceType::Ram;
  int bits = 64;           ///< address size, counting addressable units; Address offsets count bytes
  unsigned word_size = 1;  ///< bytes per addressable unit
  int unique = 0;          ///< Java's space index
  bool big_endian = false;
  bool segmented = false;  ///< x86 real/protected mode (SegmentedAddressSpace)
  /// ProtectedAddressSpace: a flat address is the selector << 16 plus the offset, where a real
  /// mode one is the segment * 16 plus it.
  bool protected_mode = false;
  const AddressSpace* overlay_base = nullptr;  ///< the space an overlay overlays
  std::int64_t overlay_id = -1;
  /// Address.toString() shows the space name: non-RAM spaces, overlays, and every memory
  /// space of a language with more than one (DefaultAddressFactory).
  bool show_name = false;

  [[nodiscard]] bool is_overlay() const { return overlay_base != nullptr; }
  /// getPointerSize.
  [[nodiscard]] int pointer_size() const { return (bits + 7) / 8; }
  [[nodiscard]] bool is_stack() const { return type == SpaceType::Stack; }
  /// AddressSpace.isMemorySpace.
  [[nodiscard]] bool is_memory() const { return type == SpaceType::Ram || type == SpaceType::Code || type == SpaceType::Other; }
  /// AddressSpace.isLoadedMemorySpace.
  [[nodiscard]] bool is_loaded() const { return type == SpaceType::Ram || type == SpaceType::Code; }
  /// AbstractAddressSpace.getMaxAddress, in bytes.
  [[nodiscard]] std::uint64_t max_offset() const {
    return bits >= 64 ? ~std::uint64_t{0} : (std::uint64_t{word_size} << bits) - 1;
  }
  /// AbstractAddressSpace.getSpaceID(): unique, log2 of the size, type.
  [[nodiscard]] int space_id() const;
  /// An offset as Address holds it: a stack's are signed, however wide they arrived.
  [[nodiscard]] std::uint64_t normal_offset(std::uint64_t offset) const {
    if (!is_stack() || bits >= 64) return offset;
    const int spare = 64 - bits;
    return static_cast<std::uint64_t>(static_cast<std::int64_t>(offset << spare) >> spare);
  }
};

/// Ghidra's ordering of spaces (AbstractAddressSpace.compareTo): non-overlays by space ID,
/// then overlays by base space, type and name.
[[nodiscard]] std::strong_ordering compare_spaces(const AddressSpace& a, const AddressSpace& b);

struct Address {
  const AddressSpace* space = nullptr;
  std::uint64_t offset = 0;  ///< in addressable units; stack offsets are two's complement

  [[nodiscard]] bool valid() const { return space != nullptr; }
  /// The oracle's canonical form: "<space>:<hex>", or a signed decimal offset for the stack.
  [[nodiscard]] std::string str() const;
  /// Ghidra's Address.compareTo: space first, then offset.
  friend std::strong_ordering operator<=>(const Address& a, const Address& b) {
    if (a.space == b.space && (a.space == nullptr || !a.space->is_stack())) return a.offset <=> b.offset;
    return compare_slowly(a, b);
  }
  [[nodiscard]] static std::strong_ordering compare_slowly(const Address& a, const Address& b);
  friend bool operator==(const Address& a, const Address& b) { return a.space == b.space && a.offset == b.offset; }
};

/// SegmentedAddressSpace.getFlatOffset: where segment:offset is.
[[nodiscard]] constexpr std::uint64_t segmented_flat(const AddressSpace& s, std::uint32_t segment, std::uint64_t offset) {
  return (std::uint64_t{segment} << (s.protected_mode ? 16 : 4)) + offset;
}
/// getDefaultSegmentFromFlat: the segment a flat address has unless another is asked for.
[[nodiscard]] constexpr std::uint32_t default_segment(const AddressSpace& s, std::uint64_t flat) {
  if (s.protected_mode) return static_cast<std::uint32_t>(flat >> 16);
  return flat > 0xfffff ? 0xffff : static_cast<std::uint32_t>((flat >> 4) & 0xf000);
}
/// SegmentedAddress.normalize (getAddressInSegment): `preferred` if the flat address is within
/// the 64K it starts, else the default segment. A protected-mode flat address names its own.
[[nodiscard]] constexpr std::uint32_t segment_within(const AddressSpace& s, std::uint64_t flat, std::uint32_t preferred) {
  if (s.protected_mode) return default_segment(s, flat);
  const std::uint64_t base = std::uint64_t{preferred} << 4;
  return base <= flat && flat - base <= 0xffff ? preferred : default_segment(s, flat);
}
/// getOffsetFromFlat: the offset in `segment`.
[[nodiscard]] constexpr std::uint64_t segment_offset(const AddressSpace& s, std::uint64_t flat, std::uint32_t segment) {
  return s.protected_mode ? flat & 0xffff : flat - (std::uint64_t{segment} << 4);
}
/// getNextOpenSegment: the first segment wholly after a flat address (selectors step by 8).
[[nodiscard]] constexpr std::uint32_t next_open_segment(const AddressSpace& s, std::uint64_t flat) {
  if (s.protected_mode) return (default_segment(s, flat) + 8) & 0xfff8;
  return static_cast<std::uint32_t>(static_cast<std::int32_t>(flat) >> 4) + 1;
}

/// The order a Java HashSet of these addresses, added in this order, iterates them in.
[[nodiscard]] std::vector<Address> java_hash_order(std::vector<Address> added);
/// The order a HashSet gives back different keys with these hashes, added in turn, as indices.
[[nodiscard]] std::vector<std::size_t> java_hash_set_order(const std::vector<std::int32_t>& hashes);
/// The order a java.util.Hashtable of addresses gives them, added in this order.
[[nodiscard]] std::vector<Address> java_hashtable_order(const std::vector<Address>& added);

/// All spaces of one program. Spaces live as long as the factory; addresses point into it.
class AddressFactory {
 public:
  /// The language's spaces (from its .sla) plus Ghidra's fixed ones. `segmented_space` names
  /// the space a segmented language (x86 real mode) maps segmented; empty for others.
  [[nodiscard]] static Result<std::unique_ptr<AddressFactory>> build(
      const std::vector<lang::SpaceInfo>& sleigh, std::string_view default_space, std::string_view segmented_space = {},
      const std::map<std::string, int>& truncated = {}, bool protected_mode = false);

  [[nodiscard]] const AddressSpace* find(std::string_view name) const;
  /// AddressFactory.getAddress(String): "[space:]offset", the offset in hex with or without 0x and
  /// counting addressable units, with ".n" for a byte within one; the default space first, then
  /// the others. Nothing for what no space reads. Segmented forms aren't read.
  [[nodiscard]] std::optional<Address> parse(std::string_view text) const;
  [[nodiscard]] const AddressSpace* default_space() const { return default_; }
  [[nodiscard]] const AddressSpace* register_space() const { return register_; }
  [[nodiscard]] const AddressSpace* stack_space() const { return stack_; }
  [[nodiscard]] const AddressSpace* external_space() const { return find("EXTERNAL"); }
  [[nodiscard]] const AddressSpace* variable_space() const { return find("VARIABLE"); }
  [[nodiscard]] const AddressSpace* hash_space() const { return find("HASH"); }
  /// Adds an overlay of `base` ("Overlay Spaces" table).
  [[nodiscard]] Result<const AddressSpace*> add_overlay(std::string name, std::string_view base, std::int64_t id);
  /// Brings the overlays in line with the table of them (id and name), after an edit, undo or redo
  /// took one away or brought it back. What's gone stays, nameless, for addresses still held.
  void match_overlays(const std::vector<std::pair<std::int64_t, std::string>>& overlays);
  /// BasicCompilerSpec: the stack space is as wide as the stack pointer, at most its base.
  void set_stack_bits(int bits);
  /// A placeholder for an address-map entry whose space is gone (TYPE_DELETED).
  [[nodiscard]] const AddressSpace* deleted_space(std::string name);
  [[nodiscard]] const std::vector<std::unique_ptr<AddressSpace>>& spaces() const { return spaces_; }

 private:
  std::vector<std::unique_ptr<AddressSpace>> spaces_;
  const AddressSpace* default_ = nullptr;
  const AddressSpace* register_ = nullptr;
  const AddressSpace* stack_ = nullptr;
};

/// Decodes the long address keys Ghidra stores everywhere (AddressMapDB): a 4-bit type,
/// then a base-address index (or namespace id) and a 32-bit offset. Base addresses come
/// from the ADDRESS MAP table; relocatable keys in the default space add the image base.
class AddressMap {
 public:
  [[nodiscard]] static Result<AddressMap> load(const db::Database& db, AddressFactory& factory,
                                               std::uint64_t image_base);
  /// An invalid Address (NO_ADDRESS) for keys that decode to nothing.
  [[nodiscard]] Address decode(std::int64_t key) const;
  [[nodiscard]] const std::vector<Address>& bases() const { return bases_; }
  /// The key of a memory address (AddressMapDB.getKey), or nothing if no base covers it yet.
  [[nodiscard]] std::optional<std::int64_t> key_of(Address address) const;
  /// A run of keys that addresses go up through in step.
  struct KeyRange {
    std::uint64_t first = 0;  ///< the address of the first key
    std::int64_t first_key = 0, last_key = 0;
  };
  /// getKeyRanges: a space's keys in address order, which needn't be their own.
  [[nodiscard]] std::vector<KeyRange> key_ranges(const AddressSpace* space) const;
  /// The base that key_of(address) needs: where to add it, in Ghidra's terms.
  [[nodiscard]] Address base_for(Address address) const;
  /// Reads the ADDRESS MAP table again, after an undo took a base back or a redo returned it. Keys
  /// on what's been taken back still decode, for what the undo itself reports.
  [[nodiscard]] Result<void> reread(const db::Database& db);
  /// Adds a base, at the next index.
  void add_base(Address base) { bases_.push_back(base); }
  void set_image_base(std::uint64_t image_base) { image_base_ = image_base; }

 private:
  [[nodiscard]] const Address* base_at(std::size_t index) const;

  AddressFactory* factory_ = nullptr;
  std::vector<Address> bases_;
  std::map<std::size_t, Address> undone_;
  std::uint64_t image_base_ = 0;
};

}  // namespace geryon::program
