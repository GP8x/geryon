// MSP430_ElfExtension: its types and data type suffix are the profile's.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

class Msp430Extension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "MSP430_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_MSP430; }
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()) && b.language().description().processor == "TI_MSP430"; }
  /// ElfLoaderOptionsFactory.IMAGE16_BASE_DEFAULT, for the 16-bit and the 20-bit space alike.
  [[nodiscard]] std::int64_t default_image_base(const Header&) const override { return 0x1000; }
};

}  // namespace

std::unique_ptr<Extension> make_msp430_extension() { return std::make_unique<Msp430Extension>(); }

}  // namespace geryon::loaders::elf
