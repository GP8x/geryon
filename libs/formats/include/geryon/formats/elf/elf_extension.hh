#pragma once

// ElfLoadAdapter as far as the header goes: what a processor's ElfExtension changes about reading
// an ELF (its type maps by name, MIPS64's relocation format, PIC30's halved data loads). The
// loaders' extensions (libs/loaders) derive from it and add what they do to the program they build.

#include <cstdint>
#include <memory>
#include <string_view>

#include "geryon/formats/elf/elf_header.hh"

namespace geryon::formats::elf {

// ElfConstants' machines.
constexpr std::int16_t EM_SPARC = 2, EM_386 = 3, EM_68K = 4, EM_MIPS = 8, EM_PARISC = 15, EM_SPARC32PLUS = 18, EM_PPC = 20, EM_PPC64 = 21,
                       EM_ARM = 40, EM_SH = 42, EM_SPARCV9 = 43, EM_TRICORE = 44, EM_68HC12 = 53, EM_X86_64 = 62, EM_AVR = 83,
                       EM_XTENSA = 94, EM_MSP430 = 105, EM_DSPIC30F = 118, EM_HEXAGON = 164, EM_NDS32 = 167, EM_AARCH64 = 183,
                       EM_AVR32 = 185, EM_RISCV = 243, EM_BPF = 247, EM_LOONGARCH = 258;

/// ElfLoadAdapter: the defaults, which each processor's extension overrides in part.
class Extension {
 public:
  virtual ~Extension() = default;
  /// The ElfExtension's class, as the profile names it; empty for the plain adapter.
  [[nodiscard]] virtual std::string_view name() const { return {}; }
  [[nodiscard]] virtual bool can_handle(const Header&) const { return false; }

  [[nodiscard]] virtual bool segment_writable(const ProgramHeader& p) const { return (p.p_flags & PF_W) != 0; }
  [[nodiscard]] virtual bool segment_readable(const ProgramHeader& p) const { return (p.p_flags & PF_R) != 0; }
  [[nodiscard]] virtual bool segment_executable(const ProgramHeader& p) const { return (p.p_flags & PF_X) != 0; }
  [[nodiscard]] virtual bool section_writable(const SectionHeader& s) const { return (s.sh_flags & SHF_WRITE) != 0; }
  [[nodiscard]] virtual bool section_executable(const SectionHeader& s) const { return (s.sh_flags & SHF_EXECINSTR) != 0; }
  [[nodiscard]] virtual bool section_allocated(const SectionHeader& s) const { return (s.sh_flags & SHF_ALLOC) != 0; }
  [[nodiscard]] virtual std::int64_t adjusted_load_size(const ProgramHeader& p) const { return p.p_filesz; }
  [[nodiscard]] virtual std::int64_t adjusted_memory_size(const ProgramHeader& p) const { return p.p_memsz; }
  /// getAdjustedSize(section).
  [[nodiscard]] virtual std::int64_t adjusted_size(const SectionHeader& s) const { return s.logical_size(); }
  /// getRelocationClass: MIPS64 relocations pack three types into their info.
  [[nodiscard]] virtual bool mips64_relocations(const Header&) const { return false; }
  /// What a relocation class's initElfRelocation adds after reading.
  virtual void finish_relocation(const Header&, Relocation&) const {}
  /// getDefaultImageBase.
  [[nodiscard]] virtual std::int64_t default_image_base(const Header& h) const { return h.is_64bit() ? 0x00100000LL : 0x00010000LL; }
  [[nodiscard]] virtual int linkage_block_alignment() const { return 0x1000; }
  [[nodiscard]] virtual int preferred_external_block_size() const { return 0x20000; }
  [[nodiscard]] virtual int external_block_reserve_size() const { return 0x10000; }
};

/// MIPS_Elf64Relocation's reading of the info: the symbol, the special symbol and up to three
/// types (the MIPS extensions' finish_relocation).
void mips64_finish_relocation(const Header& h, Relocation& r);
/// PIC30_ElfExtension's data loads: a segment that isn't executable, an allocated section that
/// isn't, and a debug section that isn't allocated.
[[nodiscard]] bool pic30_data_load(const ProgramHeader& p);
[[nodiscard]] bool pic30_data_load(const SectionHeader& s);

/// ElfExtensionFactory.getLoadAdapter as the header sees it: the first extension, in the profile's
/// order, whose header it is; none for the plain adapter. The loaders choose theirs the same way
/// (find_extension there), from the same classes.
[[nodiscard]] std::unique_ptr<Extension> find_extension(const Header& header);

}  // namespace geryon::formats::elf
