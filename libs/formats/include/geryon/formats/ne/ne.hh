// The New Executable (Windows 3.x and OS/2 1.x) as Ghidra's format.ne classes read it: the DOS
// header's e_lfanew, then the information block and the tables it points to. Fields keep Java's
// signed types, so what a loader works out from them goes as Java's does.

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::ne {

constexpr std::int16_t IMAGE_NE_SIGNATURE = 0x454e;  // "NE"

/// LengthStringSet and LengthStringOrdinalSet: a length byte, that many ASCII characters, and
/// for the name tables an ordinal after them.
struct LengthString {
  std::uint64_t index = 0;  ///< where the length byte is
  std::int8_t length = 0;
  std::string name;
  std::int16_t ordinal = 0;
};

/// InformationBlock: the NE header proper.
struct InformationBlock {
  // FLAGS_PROG_*, FLAGS_APP_*, OTHER_FLAGS_*.
  static constexpr std::int8_t kProgSingleData = 0x01, kProgMultipleData = 0x02, kProgGlobalInit = 0x04, kProgProtectedMode = 0x08,
                               kProg8086 = 0x10, kProg80286 = 0x20, kProg80386 = 0x40;
  static constexpr std::int8_t kProg80x87 = static_cast<std::int8_t>(0x80);
  static constexpr std::int8_t kAppLibraryModule = static_cast<std::int8_t>(0x80);

  std::int16_t ne_magic = 0;
  std::int8_t ne_ver = 0, ne_rev = 0;
  std::int16_t ne_enttab = 0, ne_cbenttab = 0;
  std::int32_t ne_crc = 0;
  std::int8_t ne_flags_prog = 0, ne_flags_app = 0;
  std::int16_t ne_autodata = 0, ne_heap = 0, ne_stack = 0;
  std::int32_t ne_csip = 0, ne_sssp = 0;
  std::int16_t ne_cseg = 0, ne_cmod = 0, ne_cbnrestab = 0, ne_segtab = 0, ne_rsrctab = 0, ne_restab = 0, ne_modtab = 0, ne_imptab = 0;
  std::int32_t ne_nrestab = 0;
  std::int16_t ne_cmovent = 0, ne_align = 0, ne_cres = 0;
  std::int8_t ne_exetyp = 0, ne_flagsothers = 0;
  std::int16_t ne_pretthunks = 0, ne_psegrefbytes = 0, ne_swaparea = 0, ne_expver = 0;

  [[nodiscard]] std::int16_t entry_point_segment() const { return static_cast<std::int16_t>((ne_csip >> 16) & 0xffff); }
  [[nodiscard]] std::int16_t entry_point_offset() const { return static_cast<std::int16_t>(ne_csip & 0xffff); }
  [[nodiscard]] std::int16_t stack_pointer_segment() const { return static_cast<std::int16_t>((ne_sssp >> 16) & 0xffff); }
  [[nodiscard]] std::int16_t stack_pointer_offset() const { return static_cast<std::int16_t>(ne_sssp & 0xffff); }
  /// getTargetOpSysAsString; Java's null as "null", as string concatenation prints it.
  [[nodiscard]] std::string target_os() const;
  [[nodiscard]] std::string application_flags_string() const;
  [[nodiscard]] std::string program_flags_string() const;
  [[nodiscard]] std::string other_flags_string() const;
};

/// SegmentRelocation: one fixup in a segment's relocation records.
struct SegmentRelocation {
  static constexpr std::int8_t kTypeLoByte = 0x00, kTypeSegment = 0x02, kTypeFarAddr = 0x03, kTypeOffset = 0x05, kTypeFarAddr48 = 0x0c,
                               kTypeOffset32 = 0x0d;
  static constexpr std::int16_t kMoveable = 0xff;
  /// TYPE_LENGTHS, by type; a type past them is Java's ArrayIndexOutOfBoundsException.
  static constexpr int kTypeLengths[] = {1, 0, 2, 4, 0, 2, 0, 0, 0, 0, 0, 0, 6, 4};

  int segment = 0;  ///< the segment the record is in (its id)
  std::int8_t type = 0, flagbyte = 0;
  std::int16_t offset = 0, target_segment = 0, target_offset = 0;

  [[nodiscard]] bool internal_ref() const { return (flagbyte & 0x03) == 0x00; }
  [[nodiscard]] bool import_ordinal() const { return (flagbyte & 0x03) == 0x01; }
  [[nodiscard]] bool import_name() const { return (flagbyte & 0x03) == 0x02; }
  [[nodiscard]] bool os_fixup() const { return (flagbyte & 0x03) == 0x03; }
  [[nodiscard]] bool additive() const { return (flagbyte & 0x04) != 0; }
  /// getValues: what the relocation table keeps.
  [[nodiscard]] std::vector<std::int64_t> values() const { return {segment, flagbyte, offset, target_segment, target_offset}; }
};

/// Segment: an entry of the segment table, and its relocations.
struct Segment {
  int segment_id = 0;  ///< the real-mode segment it loads at (0, 1, 2 … without a base)
  std::int16_t offset = 0, length = 0, flagword = 0, min_alloc = 0;
  int offset_aligned = 0;
  std::vector<SegmentRelocation> relocations;

  [[nodiscard]] bool is_data() const { return (flagword & 0x0001) != 0; }
  [[nodiscard]] bool is_code() const { return !is_data(); }
  [[nodiscard]] bool has_relocations() const { return (flagword & 0x0100) != 0; }
  [[nodiscard]] bool loader_allocated() const { return (flagword & 0x0002) != 0; }
  [[nodiscard]] bool loaded() const { return (flagword & 0x0004) != 0; }
  [[nodiscard]] bool moveable() const { return (flagword & 0x0010) != 0; }
  [[nodiscard]] bool preload() const { return (flagword & 0x0040) != 0; }
  [[nodiscard]] bool pure() const { return (flagword & 0x0020) != 0; }
  [[nodiscard]] bool read_only() const { return is_data() && (flagword & 0x0080) != 0; }
  [[nodiscard]] bool execute_only() const { return is_code() && (flagword & 0x0080) != 0; }
  [[nodiscard]] bool discardable() const { return (flagword & 0x1000) != 0; }
  [[nodiscard]] bool is_32bit() const { return (flagword & 0x2000) != 0; }
};

/// Resource, and ResourceStringTable's strings when its type is RT_STRING.
struct Resource {
  std::int16_t file_offset = 0, file_length = 0, flagword = 0, resource_id = 0, handle = 0, usage = 0;
  bool string_table = false;
  std::vector<LengthString> strings;

  [[nodiscard]] bool moveable() const { return (flagword & 0x0010) != 0; }
  [[nodiscard]] bool pure() const { return (flagword & 0x0020) != 0; }
  [[nodiscard]] bool preload() const { return (flagword & 0x0040) != 0; }
};

struct ResourceType {
  std::int16_t type_id = 0, count = 0;
  std::int32_t reserved = 0;
  std::vector<Resource> resources;
  /// ResourceType.toString.
  [[nodiscard]] std::string name() const;
};

struct ResourceName {
  std::uint64_t index = 0;
  LengthString name;
};

struct ResourceTable {
  int index = 0;
  std::int16_t alignment_shift = 0;
  std::vector<ResourceType> types;
  std::vector<ResourceName> names;
  /// getFileOffsetShifted and getFileLengthShifted: Java's int shift.
  [[nodiscard]] std::int32_t offset_shifted(const Resource& r) const;
  [[nodiscard]] std::int32_t length_shifted(const Resource& r) const;
  /// Resource.toString.
  [[nodiscard]] std::string resource_name(const Resource& r) const;
};

struct EntryPoint {
  std::int8_t flagword = 0;
  std::int16_t instruction = 0;
  std::int8_t segment = 0;
  std::int16_t offset = 0;
};

/// EntryTableBundle: `count` entries of one type; an unused bundle has none.
struct EntryBundle {
  static constexpr std::int8_t kUnused = 0x00;
  static constexpr std::int8_t kMoveable = static_cast<std::int8_t>(0xff), kConstant = static_cast<std::int8_t>(0xfe);
  std::int8_t count = 0, type = 0;
  std::vector<EntryPoint> points;
  [[nodiscard]] bool moveable() const { return type == kMoveable; }
  [[nodiscard]] bool constant() const { return type == kConstant; }
};

/// WindowsHeader: the information block and every table, read as Java reads them.
struct WindowsHeader {
  InformationBlock info;
  std::vector<Segment> segments;
  std::optional<ResourceTable> resources;  ///< none where its offset is the resident names'
  std::vector<LengthString> resident_names;
  int imported_names_index = 0;
  std::vector<std::int16_t> module_offsets;
  std::vector<LengthString> module_names;
  std::vector<EntryBundle> entries;
  std::string title = "<not set>";  ///< the non-resident name of ordinal 0
  std::vector<LengthString> non_resident_names;
};

/// NewExecutable: the DOS header's e_lfanew and the Windows header there, if it's an NE. A
/// read past the file, as Java's constructor's IOException, throws IoError; a header that
/// isn't "NE" leaves windows() empty. `base_segment` is where segment ids start (the loader's
/// 0x1000), each next one the first open segment after the last's minimum allocation, in a
/// protected-mode space (selectors stepping by 8) or a real-mode one; without a base they count
/// from 0.
class NewExecutable {
 public:
  NewExecutable(const ByteProvider& provider, std::optional<int> base_segment, bool protected_mode = false);

  [[nodiscard]] bool dos_signature() const { return dos_signature_; }
  [[nodiscard]] std::int32_t e_lfanew() const { return e_lfanew_; }
  [[nodiscard]] const std::optional<WindowsHeader>& windows() const { return windows_; }
  /// ImportedNameTable.getNameAt.
  [[nodiscard]] LengthString imported_name(std::int16_t offset) const;

 private:
  const ByteProvider* provider_;
  bool dos_signature_ = false;
  std::int32_t e_lfanew_ = 0;
  std::optional<WindowsHeader> windows_;
};

/// SymbolUtilities.ORDINAL_PREFIX.
inline constexpr std::string_view kOrdinalPrefix = "Ordinal_";

}  // namespace geryon::formats::ne
