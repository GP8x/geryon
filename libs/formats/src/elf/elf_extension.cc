#include "geryon/formats/elf/elf_extension.hh"

#include <string>

namespace geryon::formats::elf {

void mips64_finish_relocation(const Header& h, Relocation& r) {
  if (!r.mips64) return;
  // MIPS_Elf64Relocation: the info read big-endian, r_sym as the file's byte order reads it.
  auto info = static_cast<std::uint64_t>(r.r_info);
  if (h.little_endian()) info = __builtin_bswap64(info);
  auto sym = static_cast<std::uint32_t>(info >> 32);
  if (h.little_endian()) sym = __builtin_bswap32(sym);
  r.mips_symbol = static_cast<std::int32_t>(sym);
  r.mips_special_symbol = static_cast<int>((static_cast<std::uint32_t>(info) >> 24) & 0xff);
  r.mips_type = static_cast<int>(static_cast<std::uint32_t>(info) & 0xffffff);
}

namespace {

bool pic30_debug(const SectionHeader& s) { return s.name.starts_with(".debug_") || s.name == ".comment"; }

}  // namespace

bool pic30_data_load(const ProgramHeader& p) { return (p.p_flags & PF_X) == 0; }

bool pic30_data_load(const SectionHeader& s) {
  if ((s.sh_flags & SHF_ALLOC) == 0) return pic30_debug(s);
  return (s.sh_flags & SHF_EXECINSTR) == 0;
}

namespace {

/// The header's part of each processor's ElfExtension that the loaders port (their
/// make_extension's), by its Java class.
class HeaderExtension final : public Extension {
 public:
  enum class Kind { X86_32, Aarch64, Arm, Riscv, Ppc, Ppc64, Mips, Hexagon, Msp430, Avr8, Ebpf, Pic30, Hcs12x };
  HeaderExtension(std::string_view name, Kind kind) : name_(name), kind_(kind) {}

  [[nodiscard]] std::string_view name() const override { return name_; }
  [[nodiscard]] bool can_handle(const Header& elf) const override {
    switch (kind_) {
      case Kind::X86_32: return elf.e_machine == EM_386 && elf.is_32bit();
      case Kind::Aarch64: return elf.e_machine == EM_AARCH64;
      case Kind::Arm: return elf.e_machine == EM_ARM;
      case Kind::Riscv: return elf.e_machine == EM_RISCV;
      case Kind::Ppc: return elf.e_machine == EM_PPC && elf.is_32bit();
      case Kind::Ppc64: return elf.e_machine == EM_PPC64;
      case Kind::Mips: return elf.e_machine == EM_MIPS;
      case Kind::Hexagon: return elf.e_machine == EM_HEXAGON;
      case Kind::Msp430: return elf.e_machine == EM_MSP430;
      case Kind::Avr8: return elf.e_machine == EM_AVR;
      case Kind::Ebpf: return elf.e_machine == EM_BPF && elf.is_64bit();
      case Kind::Pic30: return elf.e_machine == EM_DSPIC30F;
      case Kind::Hcs12x: return elf.e_machine == EM_68HC12;
    }
    return false;
  }
  [[nodiscard]] bool mips64_relocations(const Header& h) const override { return kind_ == Kind::Mips && h.is_64bit(); }
  void finish_relocation(const Header& h, Relocation& r) const override {
    if (kind_ == Kind::Mips) mips64_finish_relocation(h, r);
  }
  [[nodiscard]] std::int64_t adjusted_load_size(const ProgramHeader& p) const override {
    return kind_ == Kind::Pic30 && pic30_data_load(p) ? p.p_filesz / 2 : p.p_filesz;
  }
  [[nodiscard]] std::int64_t adjusted_memory_size(const ProgramHeader& p) const override {
    return kind_ == Kind::Pic30 && pic30_data_load(p) ? p.p_memsz / 2 : p.p_memsz;
  }
  [[nodiscard]] std::int64_t adjusted_size(const SectionHeader& s) const override {
    if (kind_ != Kind::Pic30) return Extension::adjusted_size(s);
    return pic30_data_load(s) ? s.sh_size / 2 : s.sh_size;
  }
  /// ElfLoaderOptionsFactory.IMAGE16_BASE_DEFAULT, for MSP430's 16-bit and 20-bit spaces alike.
  [[nodiscard]] std::int64_t default_image_base(const Header& h) const override {
    return kind_ == Kind::Msp430 ? 0x1000 : Extension::default_image_base(h);
  }

 private:
  std::string_view name_;
  Kind kind_;
};

std::unique_ptr<Extension> make_extension(std::string_view java_class) {
  using K = HeaderExtension::Kind;
  static constexpr std::pair<std::string_view, K> kClasses[] = {
      {"X86_32_ElfExtension", K::X86_32}, {"AARCH64_ElfExtension", K::Aarch64}, {"ARM_ElfExtension", K::Arm},
      {"RISCV_ElfExtension", K::Riscv},   {"PowerPC_ElfExtension", K::Ppc},     {"PowerPC64_ElfExtension", K::Ppc64},
      {"MIPS_ElfExtension", K::Mips},     {"Hexagon_ElfExtension", K::Hexagon}, {"MSP430_ElfExtension", K::Msp430},
      {"AVR8_ElfExtension", K::Avr8},     {"eBPF_ElfExtension", K::Ebpf},       {"PIC30_ElfExtension", K::Pic30},
      {"HCS12X_ElfExtension", K::Hcs12x}};
  for (const auto& [name, kind] : kClasses) {
    if (name == java_class) return std::make_unique<HeaderExtension>(name, kind);
  }
  return nullptr;
}

}  // namespace

std::unique_ptr<Extension> find_extension(const Header& header) {
  // ElfExtensionFactory.getLoadAdapter: the first, in ClassSearcher's order, that can.
  for (const compat::ElfTypeTables& tables : header.profile().elf_extensions) {
    auto e = make_extension(tables.extension);
    if (e && e->can_handle(header)) return e;
  }
  return nullptr;
}

}  // namespace geryon::formats::elf
