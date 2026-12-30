#include "elf_extension.hh"

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

const program::AddressSpace* Extension::preferred_segment_space(Builder& b, const ProgramHeader& p) const {
  return p.is_execute() ? &b.default_space() : &b.default_data_space();
}

std::optional<AddressValue> Extension::preferred_segment_address(Builder& b, const ProgramHeader& p) const {
  const program::AddressSpace& space = *preferred_segment_space(b, p);
  std::int64_t word = p.virtual_address();
  if (&space == &b.default_space()) word += b.image_base_adjustment();
  return b.truncated(space, static_cast<std::uint64_t>(word)).value();
}

int Extension::default_alignment(Builder& b) const {
  const unsigned unit = b.default_space().word_size;
  if (unit != 1) return static_cast<int>(unit);
  return b.elf().is_64bit() ? 8 : 4;
}

const program::AddressSpace* Extension::preferred_section_space(Builder& b, const SectionHeader& s) const {
  return s.is_executable() ? &b.default_space() : &b.default_data_space();
}

std::optional<AddressValue> Extension::preferred_section_address(Builder& b, const SectionHeader& s) const {
  const program::AddressSpace& space = *preferred_section_space(b, s);
  std::int64_t word = s.address();
  if (&space == &b.default_space()) word += b.image_base_adjustment();
  return b.truncated(space, static_cast<std::uint64_t>(word)).value();
}

std::optional<std::string> Extension::relocation_type(Builder& b, const RelocationTable&, const detail::StructType& standard) const {
  return b.define(standard.fields());
}

void Extension::process_got_plt(Builder& b) const { b.process_default_got_plt(); }

std::unique_ptr<Extension> make_extension(std::string_view java_class) {
  if (java_class == "X86_32_ElfExtension") return make_x86_32_extension();
  if (java_class == "AARCH64_ElfExtension") return make_aarch64_extension();
  if (java_class == "ARM_ElfExtension") return make_arm_extension();
  if (java_class == "RISCV_ElfExtension") return make_riscv_extension();
  if (java_class == "PowerPC_ElfExtension") return make_ppc_extension();
  if (java_class == "PowerPC64_ElfExtension") return make_ppc64_extension();
  if (java_class == "MIPS_ElfExtension") return make_mips_extension();
  if (java_class == "Hexagon_ElfExtension") return make_hexagon_extension();
  if (java_class == "MSP430_ElfExtension") return make_msp430_extension();
  if (java_class == "AVR8_ElfExtension") return make_avr8_extension();
  if (java_class == "eBPF_ElfExtension") return make_ebpf_extension();
  if (java_class == "PIC30_ElfExtension") return make_pic30_extension();
  if (java_class == "HCS12X_ElfExtension") return make_hcs12x_extension();
  return nullptr;
}

std::unique_ptr<Extension> find_extension(const Header& header) {
  // ElfExtensionFactory.getLoadAdapter: the first, in ClassSearcher's order, that can.
  for (const compat::ElfTypeTables& tables : header.profile().elf_extensions) {
    auto e = make_extension(tables.extension);
    if (e && e->can_handle(header)) return e;
  }
  return nullptr;
}

}  // namespace geryon::loaders::elf
