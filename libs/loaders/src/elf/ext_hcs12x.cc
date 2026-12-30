// HCS12X_ElfExtension: ELF's paged addresses, as the HCS-12 and HCS-12X memory maps place them.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

class Hcs12xExtension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "HCS12X_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_68HC12; }
  [[nodiscard]] bool can_handle(Builder& b) const override {
    const std::string& processor = b.language().description().processor;
    return can_handle(b.elf()) && (processor == "HCS-12" || processor == "HCS-12X");
  }

  [[nodiscard]] std::optional<AddressValue> preferred_segment_address(Builder& b, const ProgramHeader& p) const override {
    const program::AddressSpace& space = *preferred_segment_space(b, p);
    std::int64_t word = p.virtual_address();
    if (&space == &b.default_space()) word += b.image_base_adjustment();
    return b.truncated(space, static_cast<std::uint64_t>(translate(b, word))).value();
  }

  [[nodiscard]] std::optional<AddressValue> preferred_section_address(Builder& b, const SectionHeader& s) const override {
    const program::AddressSpace& space = *preferred_section_space(b, s);
    std::int64_t word = s.address();
    if (&space == &b.default_space()) word += b.image_base_adjustment();
    return b.truncated(space, static_cast<std::uint64_t>(translate(b, word))).value();
  }

  [[nodiscard]] std::optional<AddressValue> evaluate_symbol(Builder& b, const Symbol&, std::optional<AddressValue> address, bool external) const override {
    if (external || !address) return address;
    const auto offset = static_cast<std::uint64_t>(translate(b, static_cast<std::int64_t>(address->offset)));
    // Address.getNewAddress: out of the space's bounds, it throws.
    const auto at = b.parse(address->space + ":0");
    if (at && offset > at->base->max_offset()) throw IoError("Address offset out of bounds: 0x" + hex(offset));
    return AddressValue{address->space, offset};
  }

 private:
  static std::string hex(std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
    return buf;
  }

  /// hcs12TranslatePagedAddress: the page in bits 16-23, the CPU's 16-bit address below.
  static std::int64_t translate(Builder& b, std::int64_t word) {
    const std::int64_t page = (word >> 16) & 0xff, addr = word & 0xffff;
    if (b.language().description().processor == "HCS-12X") return translate_x(page, addr);
    switch (addr & 0xc000) {
      case 0x0000: return (0x3d << 14) | (addr & 0x3fff);  // PPAGE 3D
      case 0x4000: return (0x3e << 14) | (addr & 0x3fff);  // PPAGE 3E
      case 0x8000: return (page << 14) | (addr & 0x3fff);  // PPAGE window
      default: return (0x3f << 14) | (addr & 0x3fff);      // PPAGE 3F
    }
  }

  /// hcs12xTranslatePagedAddress: registers, then the EPAGE, RPAGE and PPAGE windows and their
  /// fixed pages.
  static std::int64_t translate_x(std::int64_t page, std::int64_t addr) {
    if ((addr & 0xfc00) == 0x0) return addr;
    if ((addr & 0xfc00) == 0x800) return 0x100000 | (page << 10) | (addr & 0x3ff);
    if ((addr & 0xfc00) == 0xc00) return (0x4ff << 10) | (addr & 0x3ff);
    if ((addr & 0xf000) == 0x1000) return (page << 12) | (addr & 0xfff);
    if ((addr & 0xf000) == 0x2000) return (0xfe << 12) | (addr & 0xfff);
    if ((addr & 0xf000) == 0x3000) return (0xff << 12) | (addr & 0xfff);
    if ((addr & 0xc000) == 0x4000) return 0x400000 | (0xfd << 14) | (addr & 0x3fff);
    if ((addr & 0xc000) == 0x8000) return 0x400000 | (page << 14) | (addr & 0x3fff);
    return 0x400000 | (0xff << 14) | (addr & 0x3fff);
  }
};

}  // namespace

std::unique_ptr<Extension> make_hcs12x_extension() { return std::make_unique<Hcs12xExtension>(); }

}  // namespace geryon::loaders::elf
