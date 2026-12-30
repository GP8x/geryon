#pragma once

// The processors' ELF extensions, one file each, made by their Java class's name.

#include <memory>
#include <string_view>

#include "elf_extension.hh"

namespace geryon::loaders::elf {

[[nodiscard]] std::unique_ptr<Extension> make_x86_32_extension();
[[nodiscard]] std::unique_ptr<Extension> make_aarch64_extension();
[[nodiscard]] std::unique_ptr<Extension> make_arm_extension();
[[nodiscard]] std::unique_ptr<Extension> make_riscv_extension();
[[nodiscard]] std::unique_ptr<Extension> make_ppc_extension();
[[nodiscard]] std::unique_ptr<Extension> make_ppc64_extension();
[[nodiscard]] std::unique_ptr<Extension> make_mips_extension();
[[nodiscard]] std::unique_ptr<Extension> make_hexagon_extension();
[[nodiscard]] std::unique_ptr<Extension> make_msp430_extension();
[[nodiscard]] std::unique_ptr<Extension> make_avr8_extension();
[[nodiscard]] std::unique_ptr<Extension> make_ebpf_extension();
[[nodiscard]] std::unique_ptr<Extension> make_pic30_extension();
[[nodiscard]] std::unique_ptr<Extension> make_hcs12x_extension();

/// The extension Ghidra's class of that name is; none for one not ported.
[[nodiscard]] std::unique_ptr<Extension> make_extension(std::string_view java_class);

}  // namespace geryon::loaders::elf
