// ElfHeader and what it parses (ghidra.app.util.bin.format.elf): program and section headers,
// the dynamic table, string and symbol tables, relocation tables. Values are kept as Java has
// them: a Java long is an int64_t and keeps its sign, an unsigned 32-bit field read into one is
// zero-extended.

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/formats/bytes.hh"

namespace geryon::formats::elf {

// ElfConstants.
constexpr int kEiNident = 16, kEiData = 5;
constexpr std::int8_t kClass32 = 1, kClass64 = 2, kDataLe = 1, kDataBe = 2;
constexpr std::int16_t kEtRel = 1, kEtExec = 2, kEtDyn = 3, kEtCore = 4;
constexpr std::int64_t kElf32InvalidOffset = 0xFFFFFFFFLL;
constexpr int kPnXnum = 0xffff;
constexpr int kPadLength = 7;

// ElfProgramHeaderConstants.
constexpr int PT_NULL = 0, PT_LOAD = 1, PT_DYNAMIC = 2, PT_INTERP = 3, PT_NOTE = 4, PT_SHLIB = 5, PT_PHDR = 6, PT_TLS = 7;
constexpr int PT_GNU_EH_FRAME = 0x6474e550, PT_GNU_STACK = 0x6474e551, PT_GNU_RELRO = 0x6474e552;
constexpr int PF_X = 1, PF_W = 2, PF_R = 4;

// ElfSectionHeaderConstants.
constexpr int SHT_NULL = 0, SHT_PROGBITS = 1, SHT_SYMTAB = 2, SHT_STRTAB = 3, SHT_RELA = 4, SHT_HASH = 5, SHT_DYNAMIC = 6, SHT_NOTE = 7,
              SHT_NOBITS = 8, SHT_REL = 9, SHT_DYNSYM = 11, SHT_SYMTAB_SHNDX = 18, SHT_RELR = 19;
constexpr int SHT_ANDROID_REL = 0x60000001, SHT_ANDROID_RELA = 0x60000002, SHT_ANDROID_RELR = 0x6fffff00;
constexpr int SHT_GNU_verdef = 0x6ffffffd, SHT_GNU_verneed = 0x6ffffffe, SHT_GNU_versym = 0x6fffffff;
// Java's int constants, widened to long where flags are tested, keep their sign.
constexpr std::int64_t SHF_WRITE = 0x1, SHF_ALLOC = 0x2, SHF_EXECINSTR = 0x4, SHF_TLS = 0x400, SHF_COMPRESSED = 0x800;
constexpr std::int16_t SHN_UNDEF = 0, SHN_LORESERVE = static_cast<std::int16_t>(0xff00), SHN_LOPROC = static_cast<std::int16_t>(0xff00),
                       SHN_HIPROC = static_cast<std::int16_t>(0xff1f), SHN_ABS = static_cast<std::int16_t>(0xfff1),
                       SHN_COMMON = static_cast<std::int16_t>(0xfff2), SHN_XINDEX = static_cast<std::int16_t>(0xffff);

// ElfDynamicType values.
constexpr int DT_NULL = 0, DT_NEEDED = 1, DT_PLTRELSZ = 2, DT_PLTGOT = 3, DT_HASH = 4, DT_STRTAB = 5, DT_SYMTAB = 6, DT_RELA = 7,
              DT_RELASZ = 8, DT_RELAENT = 9, DT_STRSZ = 10, DT_SYMENT = 11, DT_INIT = 12, DT_FINI = 13, DT_SONAME = 14, DT_RPATH = 15,
              DT_REL = 17, DT_RELSZ = 18, DT_RELENT = 19, DT_PLTREL = 20, DT_DEBUG = 21, DT_JMPREL = 23, DT_INIT_ARRAY = 25,
              DT_FINI_ARRAY = 26, DT_INIT_ARRAYSZ = 27, DT_FINI_ARRAYSZ = 28, DT_RUNPATH = 29, DT_PREINIT_ARRAY = 32,
              DT_PREINIT_ARRAYSZ = 33, DT_RELRSZ = 35, DT_RELR = 36, DT_RELRENT = 37;
constexpr int DT_ANDROID_REL = 0x6000000F, DT_ANDROID_RELSZ = 0x60000010, DT_ANDROID_RELA = 0x60000011, DT_ANDROID_RELASZ = 0x60000012,
              DT_ANDROID_RELR = 0x6FFFE000, DT_ANDROID_RELRSZ = 0x6FFFE001, DT_ANDROID_RELRENT = 0x6FFFE003;
constexpr int DT_GNU_PRELINKED = 0x6ffffdf5, DT_GNU_HASH = 0x6ffffef5, DT_GNU_XHASH = 0x6ffffef4;

// ElfSymbol.
constexpr std::int8_t STB_LOCAL = 0, STB_GLOBAL = 1, STB_WEAK = 2, STB_GNU_UNIQUE = 10;
constexpr std::int8_t STT_NOTYPE = 0, STT_OBJECT = 1, STT_FUNC = 2, STT_SECTION = 3, STT_FILE = 4, STT_COMMON = 5, STT_TLS = 6,
                      STT_RELC = 8, STT_SRELC = 9;
constexpr std::int8_t STV_DEFAULT = 0, STV_INTERNAL = 1, STV_HIDDEN = 2, STV_PROTECTED = 3;

class Header;
class Extension;

/// ElfProgramHeader.
struct ProgramHeader {
  const Header* header = nullptr;
  std::uint64_t reader_index = 0;  ///< where it was read
  std::int32_t p_type = 0, p_flags = 0;
  std::int64_t p_offset = 0, p_vaddr = 0, p_paddr = 0, p_filesz = 0, p_memsz = 0, p_align = 0;

  [[nodiscard]] std::string type_name() const;
  [[nodiscard]] std::optional<std::string> description() const;
  [[nodiscard]] std::string comment() const;
  [[nodiscard]] bool is_read() const;
  [[nodiscard]] bool is_write() const;
  [[nodiscard]] bool is_execute() const;
  [[nodiscard]] std::int64_t adjusted_memory_size() const;
  [[nodiscard]] std::int64_t adjusted_load_size() const;
  [[nodiscard]] bool invalid_offset() const;
  /// getOffset(virtualAddress): where in the file a loaded address is.
  [[nodiscard]] std::int64_t offset_of(std::int64_t virtual_address) const;
  [[nodiscard]] std::int64_t virtual_address() const;
  [[nodiscard]] std::int64_t physical_address() const;
};

/// ElfCompressedSectionHeader.
struct CompressedHeader {
  std::int32_t type = 0;
  std::int64_t size = 0, align = 0;
  int header_size = 0;
};

/// ElfSectionHeader.
struct SectionHeader {
  const Header* header = nullptr;
  std::uint64_t reader_index = 0;
  std::int32_t sh_name = 0, sh_type = 0;
  std::int64_t sh_flags = 0, sh_addr = 0, sh_offset = 0, sh_size = 0;
  std::int32_t sh_link = 0, sh_info = 0;
  std::int64_t sh_addralign = 0, sh_entsize = 0;
  std::string name;
  std::optional<CompressedHeader> compressed;

  [[nodiscard]] std::int64_t address() const;
  [[nodiscard]] std::int64_t address_alignment() const { return compressed ? compressed->align : sh_addralign; }
  [[nodiscard]] bool is_writable() const;
  [[nodiscard]] bool is_executable() const;
  [[nodiscard]] bool is_alloc() const;
  [[nodiscard]] bool is_no_bits() const { return sh_type == SHT_NOBITS; }
  [[nodiscard]] bool invalid_offset() const;
  [[nodiscard]] std::int64_t logical_size() const { return compressed ? compressed->size : sh_size; }
  [[nodiscard]] std::string type_name() const;
  /// setAddress, for a relocatable file's sections.
  void set_address(std::int64_t address);
};

/// ElfDynamic.
struct Dynamic {
  std::int32_t tag = 0;
  std::int64_t value = 0;
};

/// ElfDynamicTable.
struct DynamicTable {
  std::vector<Dynamic> dynamics;
  std::int64_t file_offset = 0, address_offset = 0;
  [[nodiscard]] std::vector<Dynamic> of(int tag) const;
  [[nodiscard]] std::optional<std::int64_t> value(int tag) const;
  [[nodiscard]] bool contains(int tag) const { return value(tag).has_value(); }
};

/// ElfStringTable.
struct StringTable {
  const Header* header = nullptr;
  const SectionHeader* section = nullptr;
  std::int64_t file_offset = 0, address_offset = 0, length = 0;
  /// readString: nothing if it can't be read, which is logged.
  [[nodiscard]] std::optional<std::string> read(std::int64_t offset) const;
  [[nodiscard]] std::int64_t address() const;
};

struct SymbolTable;

/// ElfSymbol.
struct Symbol {
  const SymbolTable* table = nullptr;
  int index = 0;
  std::int32_t st_name = 0;
  std::int64_t st_value = 0, st_size = 0;
  std::int8_t st_info = 0, st_other = 0;
  std::int16_t st_shndx = 0;
  std::optional<std::string> name;

  [[nodiscard]] std::int8_t bind() const { return static_cast<std::int8_t>(st_info >> 4); }  // Java's: sign-extending
  [[nodiscard]] std::int8_t type() const { return static_cast<std::int8_t>(st_info & 0xf); }
  [[nodiscard]] std::int8_t visibility() const { return static_cast<std::int8_t>(st_other & 0x03); }
  [[nodiscard]] bool is_local() const { return bind() == STB_LOCAL; }
  [[nodiscard]] bool is_global() const { return bind() == STB_GLOBAL; }
  [[nodiscard]] bool is_weak() const { return bind() == STB_WEAK; }
  [[nodiscard]] bool is_external() const { return (is_global() || is_weak()) && st_shndx == SHN_UNDEF; }
  [[nodiscard]] bool is_section() const { return type() == STT_SECTION; }
  [[nodiscard]] bool is_function(bool entry_points_only = false) const;
  [[nodiscard]] bool is_object() const { return type() == STT_OBJECT; }
  [[nodiscard]] bool is_file() const { return type() == STT_FILE; }
  [[nodiscard]] bool is_tls() const { return type() == STT_TLS; }
  [[nodiscard]] bool is_no_type() const { return type() == STT_NOTYPE; }
  [[nodiscard]] bool is_absolute() const { return st_shndx == SHN_ABS; }
  [[nodiscard]] bool is_common() const { return st_shndx == SHN_COMMON; }
  [[nodiscard]] bool processor_specific_section_index() const;
  [[nodiscard]] int extended_section_index() const;
  /// getFormattedName.
  [[nodiscard]] std::string formatted_name() const;
};

/// ElfSymbolTable.
struct SymbolTable {
  const SectionHeader* section = nullptr;
  const StringTable* strings = nullptr;
  std::vector<std::int32_t> section_index_table;  ///< SHT_SYMTAB_SHNDX, if any
  bool has_section_index_table = false;
  std::int64_t file_offset = 0, address_offset = 0, length = 0, entry_size = 0;
  bool is_dynamic = false;
  std::vector<Symbol> symbols;

  [[nodiscard]] const Symbol* symbol(int index) const;
  [[nodiscard]] std::optional<std::string> symbol_name(int index) const;
  [[nodiscard]] std::string formatted_symbol_name(int index) const;
  [[nodiscard]] std::vector<std::string> source_files() const;
};

/// ElfRelocation (and MIPS_Elf64Relocation, which reads the info field its own way).
struct Relocation {
  std::int64_t r_offset = 0, r_info = 0, r_addend = 0;
  bool has_addend = false, is_32bit = false;
  int index = 0;
  bool mips64 = false;
  int mips_symbol = 0;          ///< MIPS_Elf64Relocation's symbolIndex
  int mips_special_symbol = 0;  ///< its specialSymbolIndex
  int mips_type = 0;            ///< its type: up to three types, a byte each, the first lowest

  [[nodiscard]] int symbol_index() const;
  [[nodiscard]] int type() const;
  void set_type(std::int64_t type);
};

/// ElfRelocationTable.
struct RelocationTable {
  enum class Format { Default, Android, Relr };
  Format format = Format::Default;
  const SectionHeader* section = nullptr;            ///< the table's own, if any
  const SectionHeader* relocated_section = nullptr;  ///< sh_info's
  const SymbolTable* symbols = nullptr;
  std::int64_t file_offset = 0, address_offset = 0, length = 0, entry_size = 0;
  bool addend = false;
  std::vector<Relocation> relocations;

  [[nodiscard]] bool missing_required_symbol_table() const;
};

/// ElfHeader: the file's header, and everything parse() reads from it. Parsing never throws
/// past the constructor: what's broken is logged, as Java logs it.
class Header {
 public:
  /// The header itself; IoError if it isn't ELF ("Not a valid ELF executable." …).
  Header(const ByteProvider& provider, const compat::Profile& profile, std::function<void(const std::string&)> log);
  ~Header();
  Header(const Header&) = delete;
  Header& operator=(const Header&) = delete;

  /// parse: the tables. The extension is chosen first, as initElfLoadAdapter does.
  void parse(std::unique_ptr<Extension> extension);
  void parse_section_headers();

  [[nodiscard]] const ByteProvider& provider() const { return provider_; }
  [[nodiscard]] const BinaryReader& reader() const { return reader_; }
  [[nodiscard]] const Extension& extension() const;
  [[nodiscard]] Extension& extension();
  [[nodiscard]] const compat::Profile& profile() const { return profile_; }
  [[nodiscard]] const compat::ElfTypeTables& types() const { return *types_; }
  void log(const std::string& message) const { log_(message); }

  [[nodiscard]] bool big_endian() const { return e_ident_data == kDataBe; }
  [[nodiscard]] bool little_endian() const { return e_ident_data == kDataLe; }
  [[nodiscard]] bool is_32bit() const { return e_ident_class == kClass32; }
  [[nodiscard]] bool is_64bit() const { return e_ident_class == kClass64; }
  [[nodiscard]] bool is_relocatable() const { return e_type == kEtRel; }
  [[nodiscard]] bool is_shared_object() const { return e_type == kEtDyn; }
  [[nodiscard]] bool is_executable() const { return e_type == kEtExec; }

  [[nodiscard]] std::int64_t adjust_for_prelink(std::int64_t address) const;
  [[nodiscard]] std::int64_t unadjust_for_prelink(std::int64_t address) const;
  [[nodiscard]] std::int64_t find_image_base() const;
  [[nodiscard]] std::int64_t image_base() const;
  [[nodiscard]] bool is_prelinked() const;
  [[nodiscard]] std::int64_t prelink_image_base() const;
  [[nodiscard]] bool section_loaded(const SectionHeader& section) const;
  [[nodiscard]] std::int64_t entry() const { return e_entry == 0 ? 0 : adjust_for_prelink(e_entry); }

  [[nodiscard]] std::vector<SectionHeader>& sections() { return sections_; }
  [[nodiscard]] const std::vector<SectionHeader>& sections() const { return sections_; }
  [[nodiscard]] std::vector<const SectionHeader*> sections(int type) const;
  /// getSection(name): IoError for more than one.
  [[nodiscard]] const SectionHeader* section(std::string_view name) const;
  [[nodiscard]] const SectionHeader* section_at(std::int64_t address) const;
  [[nodiscard]] const SectionHeader* section_load_header_containing(std::int64_t address) const;
  [[nodiscard]] const SectionHeader* section_containing_file_range(std::int64_t offset, std::int64_t length) const;
  [[nodiscard]] int section_index(const SectionHeader& section) const;
  [[nodiscard]] std::vector<ProgramHeader>& program_headers() { return program_headers_; }
  [[nodiscard]] const std::vector<ProgramHeader>& program_headers() const { return program_headers_; }
  [[nodiscard]] std::vector<const ProgramHeader*> program_headers(int type) const;
  [[nodiscard]] const ProgramHeader* program_header_program_header() const;
  [[nodiscard]] const ProgramHeader* program_header_at(std::int64_t address) const;
  [[nodiscard]] const ProgramHeader* program_load_header_containing(std::int64_t address) const;
  [[nodiscard]] const ProgramHeader* program_load_header_containing_file_offset(std::int64_t offset) const;
  [[nodiscard]] const DynamicTable* dynamic_table() const { return dynamic_table_ ? &*dynamic_table_ : nullptr; }
  [[nodiscard]] const std::vector<std::string>& dynamic_library_names() const { return library_names_; }
  [[nodiscard]] const StringTable* dynamic_string_table() const { return dynamic_strings_; }
  [[nodiscard]] const std::vector<std::unique_ptr<StringTable>>& string_tables() const { return string_tables_; }
  [[nodiscard]] const StringTable* string_table(const SectionHeader& section) const;
  [[nodiscard]] const SymbolTable* dynamic_symbol_table() const { return dynamic_symbols_; }
  [[nodiscard]] const std::vector<std::unique_ptr<SymbolTable>>& symbol_tables() const { return symbol_tables_; }
  [[nodiscard]] const SymbolTable* symbol_table(const SectionHeader* section) const;
  [[nodiscard]] const std::vector<std::unique_ptr<RelocationTable>>& relocation_tables() const { return relocation_tables_; }
  [[nodiscard]] const RelocationTable* relocation_table_at(std::int64_t file_offset) const;
  /// The type's entry in the maps ElfHeader builds (Ghidra's own and the extension's).
  [[nodiscard]] const compat::ElfType* program_header_type(int type) const;
  [[nodiscard]] const compat::ElfType* section_header_type(int type) const;
  [[nodiscard]] const compat::ElfType* dynamic_type(int type) const;
  /// getTypeSuffix: the extension's, or nothing.
  [[nodiscard]] std::optional<std::string> type_suffix() const;

  std::int8_t e_ident_class = 0, e_ident_data = 0, e_ident_version = 0, e_ident_osabi = 0, e_ident_abiversion = 0;
  std::int16_t e_type = 0, e_machine = 0;
  std::int32_t e_version = 0;
  std::int64_t e_entry = 0, e_phoff = 0, e_shoff = 0;
  std::int32_t e_flags = 0;
  std::int16_t e_ehsize = 0, e_phentsize = 0, e_shentsize = 0;
  int e_phnum = 0, e_shnum = 0, e_shstrndx = 0;

 private:
  [[nodiscard]] bool contains_region(std::int64_t offset, int length) const {
    return offset >= 0 && offset + length <= static_cast<std::int64_t>(provider_.length());
  }
  [[nodiscard]] std::optional<SectionHeader> read_section0() const;
  [[nodiscard]] SectionHeader read_section(std::uint64_t at) const;
  [[nodiscard]] ProgramHeader read_program_header(std::uint64_t at) const;
  void update_name(SectionHeader& section, int index) const;
  void parse_program_headers();
  void parse_dynamic_table();
  void parse_string_tables();
  void parse_dynamic_library_names();
  void parse_symbol_tables();
  void parse_relocation_tables();
  void parse_section_relocations(const SectionHeader& section);
  void parse_dynamic_relocations(int address_tag, std::optional<int> entry_size_tag, int size_tag, bool addend);
  [[nodiscard]] std::unique_ptr<SymbolTable> read_symbol_table(const SectionHeader* section, std::int64_t file_offset, std::int64_t address,
                                                               std::int64_t length, std::int64_t entry_size, const StringTable* strings,
                                                               std::vector<std::int32_t> section_indexes, bool has_indexes, bool dynamic);
  [[nodiscard]] std::unique_ptr<RelocationTable> read_relocation_table(const SectionHeader* section, std::int64_t file_offset,
                                                                       std::int64_t address, std::int64_t length, std::int64_t entry_size,
                                                                       bool addend, const SymbolTable* symbols,
                                                                       const SectionHeader* relocated, RelocationTable::Format format);
  [[nodiscard]] Relocation make_relocation(int index, bool addend, std::int64_t offset, std::int64_t info, std::int64_t r_addend) const;
  [[nodiscard]] Relocation read_relocation(BinaryReader& r, int index, bool addend) const;
  [[nodiscard]] std::unique_ptr<SymbolTable> parse_dynamic_symbol_table();
  [[nodiscard]] int gnu_hash_symbol_count(std::int64_t offset);
  [[nodiscard]] std::int64_t max_offset_for_loaded_region_containing(std::int64_t offset, std::int64_t min_size) const;

  const ByteProvider& provider_;
  const compat::Profile& profile_;
  std::function<void(const std::string&)> log_;
  BinaryReader reader_;
  bool parsed_ = false, parsed_sections_ = false;
  bool has_section_index_tables_ = false;
  std::unique_ptr<Extension> extension_;
  const compat::ElfTypeTables* types_ = nullptr;
  std::vector<SectionHeader> sections_;
  std::vector<ProgramHeader> program_headers_;
  std::optional<DynamicTable> dynamic_table_;
  std::vector<std::string> library_names_;
  std::vector<std::unique_ptr<StringTable>> string_tables_;
  const StringTable* dynamic_strings_ = nullptr;
  std::vector<std::unique_ptr<SymbolTable>> symbol_tables_;
  const SymbolTable* dynamic_symbols_ = nullptr;
  std::vector<std::unique_ptr<RelocationTable>> relocation_tables_;
  mutable std::optional<std::int64_t> image_base_, prelink_base_;
};

}  // namespace geryon::formats::elf
