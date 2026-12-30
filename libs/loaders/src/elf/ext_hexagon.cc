// Hexagon_ElfExtension: its types and data type suffix are the profile's.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

class HexagonExtension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "Hexagon_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_HEXAGON; }
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()) && b.language().description().processor == "Hexagon"; }
};

}  // namespace

std::unique_ptr<Extension> make_hexagon_extension() { return std::make_unique<HexagonExtension>(); }

}  // namespace geryon::loaders::elf
