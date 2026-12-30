// AVR8_ElfExtension: the code space has 2-byte words where ELF counts bytes.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

class Avr8Extension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "AVR8_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_AVR; }
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()) && b.language().description().processor == "AVR8"; }

  [[nodiscard]] std::int64_t adjusted_memory_offset(std::int64_t offset, const program::AddressSpace& space) const override {
    return space.name == "code" ? offset >> 1 : offset;
  }

  /// st_value is a byte offset into the code space, not a word's: the symbols' base there is
  /// the address less twice the value. Where that underflows, Address.subtract throws, and the
  /// symbol goes unplaced.
  [[nodiscard]] std::optional<AddressValue> evaluate_symbol(Builder& b, const Symbol& s, std::optional<AddressValue> address, bool external) const override {
    if (!address || address->space != "code" || external) return address;
    const auto value = static_cast<std::uint64_t>(s.st_value);
    if (value << 1 > address->offset) {
      const auto at = b.parse(address->space + ":" + hex(address->offset));
      throw IoError("Address Overflow in subtract: " + (at ? at->shown(true) : address->space) + " - 0x" + hex(value << 1));
    }
    return AddressValue{address->space, address->offset - (value << 1) + value};
  }

 private:
  static std::string hex(std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
    return buf;
  }
};

}  // namespace

std::unique_ptr<Extension> make_avr8_extension() { return std::make_unique<Avr8Extension>(); }

}  // namespace geryon::loaders::elf
