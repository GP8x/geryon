#pragma once

// The processors' ELF relocation handlers, one file each, made by their Java class's name.

#include <memory>
#include <string_view>

#include "elf_relocation.hh"

namespace geryon::loaders::elf {

/// The handler Ghidra's class of that name is; none for one not ported.
[[nodiscard]] std::unique_ptr<RelocationHandler> make_relocation_handler(const compat::Profile& profile, std::string_view java_class);

[[nodiscard]] std::unique_ptr<RelocationHandler> make_x86_64_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_x86_32_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_aarch64_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_arm_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_riscv_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_ppc_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_ppc64_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_mips_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_sh_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_sparc_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_sparc64_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_loongarch_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_hexagon_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_msp430_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_msp430x_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_avr8_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_xtensa_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_ebpf_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_nds32_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_avr32_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_pic30_handler(const compat::Profile& profile);
[[nodiscard]] std::unique_ptr<RelocationHandler> make_tricore_handler(const compat::Profile& profile);
/// PowerPC64_ElfExtension.getPpc64ElfABIVersion.
[[nodiscard]] int ppc64_abi_version(const Header& elf);

}  // namespace geryon::loaders::elf
