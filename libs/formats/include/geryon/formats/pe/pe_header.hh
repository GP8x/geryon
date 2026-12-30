// The Portable Executable's headers as Ghidra's PortableExecutable reads them: the DOS header and
// stub, the Rich table, the NT, file and optional headers, the section headers and the COFF symbols.

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::pe {

/// What header parsing says as it goes (the log some of Java's getters take).
using Log = std::function<void(const std::string&)>;

/// PeUtils.alignUp: Math.ceilDiv(value, alignment) * alignment, on ints.
[[nodiscard]] std::int32_t align_up(std::int32_t value, std::int32_t alignment);

constexpr std::int32_t IMAGE_NT_SIGNATURE = 0x00004550;  // PE\0\0
constexpr int kSizeofDosHeader = 64, kSizeofFileHeader = 20, kSizeofSectionHeader = 40, kSizeofSymbol = 18;
constexpr int kSizeofOptional32 = 224, kSizeofOptional64 = 240, kDirectoryEntries = 16;
constexpr std::int32_t kMaxSaneCount = 0x10000;  // NTHeader.MAX_SANE_COUNT
constexpr std::int16_t IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10b, IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20b, IMAGE_ROM_OPTIONAL_HDR_MAGIC = 0x107;
constexpr std::int32_t IMAGE_FILE_DLL = 0x2000;
constexpr std::uint16_t IMAGE_FILE_MACHINE_I386 = 0x14c, IMAGE_FILE_MACHINE_AMD64 = 0x8664;
constexpr std::uint16_t IMAGE_FILE_MACHINE_ARM = 0x1c0, IMAGE_FILE_MACHINE_ARMNT = 0x1c4, IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
constexpr int IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14;
constexpr std::int16_t IMAGE_SUBSYSTEM_NATIVE = 1;
// DebugCOFFSymbol's.
constexpr std::int16_t IMAGE_SYM_ABSOLUTE = -1, IMAGE_SYM_DEBUG = -2;
constexpr std::int8_t IMAGE_SYM_CLASS_EXTERNAL = 2, IMAGE_SYM_CLASS_STATIC = 3, IMAGE_SYM_CLASS_FUNCTION = 101, IMAGE_SYM_CLASS_FILE = 103;

/// DOSHeader (with OldDOSHeader's fields): e_lfanew and the stub between it and the header.
struct DosHeader {
  bool mz = false;  ///< isDosSignature
  std::uint16_t e_magic = 0, e_cblp = 0, e_cp = 0, e_crlc = 0, e_cparhdr = 0, e_minalloc = 0, e_maxalloc = 0, e_ss = 0, e_sp = 0, e_csum = 0,
                e_ip = 0, e_cs = 0, e_lfarlc = 0, e_ovno = 0;
  std::int32_t e_lfanew = 0;
  std::int64_t stub_length = 0;  ///< getProgramLen
};

/// RichTable: found between the DOS header and the NT signature, or not.
struct RichTable {
  std::int64_t offset = -1;
  int size = 0;
  std::int32_t mask = -1;
  struct Record {
    std::uint32_t comp_id = 0, count = 0;
  };
  std::vector<Record> records;
};

struct FileHeader {
  std::int16_t machine = 0;
  int number_of_sections = 0;  ///< unsigned
  std::int32_t time_date_stamp = 0, pointer_to_symbol_table = 0, number_of_symbols = 0;
  std::int16_t size_of_optional_header = 0, characteristics = 0;
  std::int64_t start = 0;  ///< startIndex
  [[nodiscard]] std::string machine_name() const { return std::to_string(static_cast<std::uint16_t>(machine)); }
  [[nodiscard]] bool lord_pe() const { return pointer_to_symbol_table == 0x726F4C5B && number_of_symbols == 0x5D455064; }
  [[nodiscard]] std::int64_t pointer_to_sections() const { return start + kSizeofFileHeader + size_of_optional_header; }
};

struct DataDirectoryEntry {
  std::int32_t virtual_address = 0, size = 0;
  bool readable = true;  ///< within the file
};

struct OptionalHeader {
  std::int16_t magic = 0;
  std::int8_t major_linker_version = 0, minor_linker_version = 0;
  std::int32_t size_of_code = 0, size_of_initialized_data = 0, size_of_uninitialized_data = 0, address_of_entry_point = 0, base_of_code = 0,
               base_of_data = 0;
  std::uint64_t image_base = 0;
  std::int32_t section_alignment = 0, file_alignment = 0;
  std::int16_t major_os = 0, minor_os = 0, major_image = 0, minor_image = 0, major_subsystem = 0, minor_subsystem = 0;
  std::int32_t win32_version = 0, size_of_image = 0, size_of_headers = 0, checksum = 0;
  std::int16_t subsystem = 0, dll_characteristics = 0;
  std::uint64_t stack_reserve = 0, stack_commit = 0, heap_reserve = 0, heap_commit = 0;
  std::int32_t loader_flags = 0, number_of_rva_and_sizes = 0;
  std::int64_t start_of_data_dirs = 0;
  std::vector<DataDirectoryEntry> directories;  ///< as the file holds them, number_of_rva_and_sizes of them
  [[nodiscard]] bool is_64bit() const { return magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC; }
};

/// SectionHeader, with its aligned values worked out (and logged about) as Java's getters do.
class SectionHeader {
 public:
  std::string name;
  int number = 0;
  std::int32_t virtual_size = 0, virtual_address = 0, size_of_raw_data = 0, pointer_to_raw_data = 0, pointer_to_relocations = 0,
               pointer_to_linenumbers = 0, characteristics = 0;
  std::int16_t number_of_relocations = 0, number_of_linenumbers = 0;

  [[nodiscard]] std::string readable_name() const;
  [[nodiscard]] std::int32_t aligned_virtual_address(const OptionalHeader& o) const;
  [[nodiscard]] std::int32_t aligned_virtual_size(const OptionalHeader& o, std::int64_t file_length, const Log& log) const;
  [[nodiscard]] std::int32_t aligned_pointer_to_raw_data(std::int64_t file_length, const Log& log) const;
  [[nodiscard]] std::int32_t aligned_size_of_raw_data(const OptionalHeader& o, std::int64_t file_length, const Log& log) const;
  [[nodiscard]] bool is_read() const { return (characteristics & 0x40000000) != 0; }
  [[nodiscard]] bool is_write() const { return (characteristics & static_cast<std::int32_t>(0x80000000U)) != 0; }
  [[nodiscard]] bool is_execute() const { return (characteristics & 0x20000000) != 0; }

 private:
  mutable std::optional<std::int32_t> aligned_va_, aligned_vs_, aligned_ptr_, aligned_raw_;
};

/// DebugCOFFSymbol and its auxiliary records, as their toString gives them.
struct CoffSymbol {
  std::optional<std::string> name;
  std::int32_t value = 0;
  std::int16_t section_number = 0, type = 0;
  std::int8_t storage_class = 0, aux_count = 0;  ///< a count past 0x7f is negative, and reads none
  std::int32_t aux_at = 0;                       ///< where its auxiliary records start
};

/// DebugCOFFSymbol: the 18-byte record at `index` (a Java int, so offsets wrap), its long name
/// from the string table at `strings`, and its auxiliary records read as Java reads them (so a
/// file that runs out fails at the same read); their text is aux_text's.
[[nodiscard]] CoffSymbol read_coff_symbol(const BinaryReader& r, std::int32_t index, std::int64_t strings);
/// DebugCOFFSymbolAux.toString of a symbol's i-th auxiliary record: by its symbol's storage
/// class, nothing for a class that has none (Java's Object.toString, which differs every run).
[[nodiscard]] std::optional<std::string> aux_text(const BinaryReader& r, const CoffSymbol& s, int i);

/// NTHeader: the file and optional headers, the sections and the symbols.
struct NtHeader {
  std::int64_t offset = 0;  ///< e_lfanew
  /// SectionLayout.MEMORY: the image as Windows maps it (a dump's module), each RVA its own
  /// offset, and no COFF symbols or string table read.
  bool memory_layout = false;
  FileHeader file;
  OptionalHeader optional;
  std::vector<SectionHeader> sections;
  std::vector<CoffSymbol> symbols;
  [[nodiscard]] std::string name() const { return optional.is_64bit() ? "IMAGE_NT_HEADERS64" : "IMAGE_NT_HEADERS32"; }
  /// rvaToPointer, FILE layout: the file offset an RVA is at, -1 if none.
  [[nodiscard]] std::int64_t rva_to_pointer(std::int64_t rva) const;
  [[nodiscard]] const SectionHeader* section_named(std::string_view name) const;
  /// checkRVA: within the image.
  [[nodiscard]] bool check_rva(std::int64_t rva) const { return 0 <= rva && rva < optional.size_of_image; }
  /// checkPointer: within a section's raw data (or just past it), else, aligned alike, an RVA.
  [[nodiscard]] bool check_pointer(std::int64_t ptr) const;
};

/// PortableExecutable: FILE layout, or MEMORY for an image as it's mapped.
class PortableExecutable {
 public:
  PortableExecutable(const ByteProvider& provider, Log log = nullptr, bool memory_layout = false);
  [[nodiscard]] const ByteProvider& provider() const { return provider_; }
  [[nodiscard]] const DosHeader& dos() const { return dos_; }
  [[nodiscard]] const RichTable& rich() const { return rich_; }
  [[nodiscard]] const std::optional<NtHeader>& nt() const { return nt_; }

 private:
  void parse_dos(BinaryReader& r);
  void parse_rich(BinaryReader& r, std::int64_t base);
  void parse_nt(BinaryReader& r);

  const ByteProvider& provider_;
  Log log_;
  bool memory_layout_ = false;
  DosHeader dos_;
  RichTable rich_;
  std::optional<NtHeader> nt_;
};

}  // namespace geryon::formats::pe
