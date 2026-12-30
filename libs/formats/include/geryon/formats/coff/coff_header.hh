#pragma once

// A COFF file as Ghidra's ghidra.app.util.bin.format.coff reads it: the file header, its
// optional (a.out) header, the section headers in their four layouts with their relocations, and
// the symbols with what their auxiliary entries say.

#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::coff {

/// CoffException: the file isn't a COFF. Loading one fails as an IOException would.
class CoffError : public IoError {
 public:
  using IoError::IoError;
};

// CoffMachineType's, as the shorts Java holds.
constexpr std::int16_t kTiCoff1 = 0x00c1, kTiCoff2 = 0x00c2;
constexpr std::int16_t kI386 = 0x014c, kAmd64 = static_cast<std::int16_t>(0x8664), kArm = 0x01c0, kArmNt = 0x01c4,
                       kArm64 = static_cast<std::int16_t>(0xaa64), kPowerPc = 0x01f0, kR3000 = 0x0162, kI960Ro = 0x0160, kI960Rw = 0x0161;

/// CoffMachineType.isMachineTypeDefined: a magic it names, other than IMAGE_FILE_MACHINE_UNKNOWN.
[[nodiscard]] bool machine_defined(std::int16_t magic);

// CoffSectionHeaderFlags.
constexpr std::int32_t STYP_DSECT = 0x0001, STYP_PAD = 0x0008, STYP_COPY = 0x0010, STYP_TEXT = 0x0020, STYP_DATA = 0x0040, STYP_BSS = 0x0080;
// CoffSymbolStorageClass.
constexpr int C_EXT = 2, C_STAT = 3, C_MOS = 8, C_STRTAG = 10, C_MOU = 11, C_UNTAG = 12, C_TPDEF = 13, C_ENTAG = 15, C_AUTO = 1, C_BLOCK = 100, C_FCN = 101,
              C_EOS = 102, C_FILE = 103, C_LINE = 104;
// CoffSymbolType.
constexpr int T_NULL = 0, DT_NON = 0, DT_FCN = 2, DT_ARY = 3;
// CoffSymbolSectionNumber.
constexpr std::int16_t N_DEBUG = -2, N_ABS = -1, N_UNDEF = 0;

/// AoutHeader (AoutHeaderMIPS reads 28 bytes more, which nothing uses).
struct AoutHeader {
  std::int16_t magic = 0, vstamp = 0;
  std::int32_t tsize = 0, dsize = 0, bsize = 0, entry = 0, text_start = 0, data_start = 0;
};

/// CoffRelocation.
struct Relocation {
  std::int32_t vaddr = 0, symndx = 0;
  std::int16_t exa = 0, type = 0;
};

/// CoffSectionHeader, or the 1, 2 or 3 the factory picks for the magic.
struct SectionHeader {
  enum class Layout : std::uint8_t { Base, Ti1, Ti2, I960 };
  Layout layout = Layout::Base;
  std::string name;
  std::int32_t paddr = 0, vaddr = 0, size = 0, scnptr = 0, relptr = 0, lnnoptr = 0, nreloc = 0, nlnno = 0, flags = 0;
  std::int16_t reserved = 0, page = 0;
  std::vector<Relocation> relocations;

  [[nodiscard]] bool explicitly_byte_aligned() const { return (reserved & 0x08) != 0; }
  [[nodiscard]] bool uninitialized_data() const { return (flags & STYP_BSS) != 0 || scnptr == 0; }
  [[nodiscard]] bool initialized_data() const { return (flags & STYP_DATA) != 0 && (flags & STYP_TEXT) == 0; }
  [[nodiscard]] bool data() const { return initialized_data() || uninitialized_data(); }
  [[nodiscard]] bool writable() const { return (flags & STYP_TEXT) == 0; }
  [[nodiscard]] bool executable() const { return (flags & STYP_TEXT) != 0; }
  [[nodiscard]] bool allocated() const { return (flags & (STYP_COPY | STYP_PAD | STYP_DSECT)) == 0; }
  /// The length of its toDataType.
  [[nodiscard]] int type_length() const;
  /// toString: its name, physical address, size and flags.
  [[nodiscard]] std::string shown() const;
};

/// CoffSymbol, with what its auxiliary entries were read as as far as the loader asks.
struct Symbol {
  std::string name;
  std::int32_t value = 0;
  std::int16_t scnum = 0, type = 0;
  std::int8_t sclass = 0, numaux = 0;
  int aux_count = 0;          ///< the entries read: none for a negative e_numaux
  bool section_aux = false;   ///< one read as a CoffSymbolAuxSection
  std::int64_t index = 0;     ///< where in the table it starts, counting aux entries

  [[nodiscard]] int basic_type() const { return type & 0xf; }
  /// getDerivedType(1 .. 6).
  [[nodiscard]] int derived_type(int which) const;
  [[nodiscard]] bool is_section() const { return type == T_NULL && value == 0 && sclass == C_STAT && section_aux; }
  /// getValue: unsigned.
  [[nodiscard]] std::int64_t unsigned_value() const { return static_cast<std::uint32_t>(value); }
};

/// CoffFileHeader: read little-endian if that's a COFF, else big-endian.
class FileHeader {
 public:
  /// CoffError for what isn't a COFF either way; IoError past the end.
  explicit FileHeader(const ByteProvider& provider);

  /// parseSectionHeaders: the section headers alone.
  void parse_section_headers();
  /// parse: the optional header, the sections with their relocations and line numbers, and the
  /// symbols.
  void parse();

  [[nodiscard]] bool little_endian() const { return reader_.little_endian(); }
  [[nodiscard]] bool ti() const { return magic == kTiCoff1 || magic == kTiCoff2; }
  /// sizeof.
  [[nodiscard]] int size() const { return ti() ? 22 : 20; }
  /// getMachineName: the TI target id, else the magic, as a signed decimal.
  [[nodiscard]] std::string machine_name() const { return std::to_string(machine()); }
  [[nodiscard]] std::int16_t machine() const { return ti() ? target_id : magic; }
  /// getImageBase.
  [[nodiscard]] std::uint64_t image_base(bool windows) const { return windows && opthdr != 0 ? 0x80 : 0; }
  /// getSymbolAtIndex: the symbol whose entry starts at that index of the table, if one does.
  [[nodiscard]] std::optional<std::size_t> symbol_at(std::int64_t index) const;

  std::int16_t magic = 0, nscns = 0;
  std::int32_t timdat = 0, symptr = 0, nsyms = 0;
  std::int16_t opthdr = 0, flags = 0, target_id = 0;
  std::optional<AoutHeader> aout;
  std::vector<SectionHeader> sections;
  std::vector<Symbol> symbols;

 private:
  [[nodiscard]] SectionHeader read_section(BinaryReader& r) const;
  /// readName: from the string table when the first int is 0.
  [[nodiscard]] std::string read_name(BinaryReader& r, bool trim) const;
  [[nodiscard]] Symbol read_symbol(BinaryReader& r) const;

  BinaryReader reader_;
  std::map<std::int64_t, std::size_t> starts_;
};

}  // namespace geryon::formats::coff
