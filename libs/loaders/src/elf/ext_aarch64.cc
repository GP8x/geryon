// AARCH64_ElfExtension.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

class Aarch64Extension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "AARCH64_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_AARCH64; }
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()) && b.language().description().processor == "AARCH64"; }

  [[nodiscard]] std::optional<AddressValue> evaluate_symbol(Builder& b, const Symbol& s, std::optional<AddressValue> address, bool external) const override {
    if (external || !address || !s.name || s.name->find_first_not_of(" \t\n\v\f\r") == std::string::npos) return address;
    const std::string& name = *s.name;
    const auto at = b.parse(address->space + ":" + to_hex(address->offset));
    if (!at) return address;
    // Mapping symbols: $x marks code, $d data; neither is kept, to keep names clear.
    if (name == "$x" || name.starts_with("$x.")) {
      b.mark_as_code(*at);
      b.set_symbol_address(s, *at);
      return std::nullopt;
    }
    if (name == "$d" || name.starts_with("$d.")) {
      b.create_undefined_data(*at, static_cast<int>(s.st_size));
      b.set_symbol_address(s, *at);
      return std::nullopt;
    }
    return address;
  }

 private:
  static std::string to_hex(std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
    return buf;
  }
};

}  // namespace

std::unique_ptr<Extension> make_aarch64_extension() { return std::make_unique<Aarch64Extension>(); }

}  // namespace geryon::loaders::elf
