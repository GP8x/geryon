// RISCV_ElfExtension.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

class RiscvExtension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "RISCV_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_RISCV; }
  [[nodiscard]] bool can_handle(Builder& b) const override {
    const auto& d = b.language().description();
    return can_handle(b.elf()) && (d.size == 32 || d.size == 64) && d.processor == "RISCV";
  }
};

}  // namespace

std::unique_ptr<Extension> make_riscv_extension() { return std::make_unique<RiscvExtension>(); }

}  // namespace geryon::loaders::elf
