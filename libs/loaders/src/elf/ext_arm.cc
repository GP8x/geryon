// ARM_ElfExtension: Thumb mode from mapping symbols and odd addresses, and the PC bias option.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

using changeset::Value;

std::string to_hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class ArmExtension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "ARM_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_ARM; }
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()) && b.language().description().processor == "ARM"; }

  void add_load_options(Header& elf, std::vector<Option>& options) const override {
    // Relocations' addends are taken to hold the PC bias, unless Green Hills made it.
    bool pc_bias = false;
    try {
      elf.parse_section_headers();
      pc_bias = elf.section(".ghsinfo") != nullptr;
    } catch (const IoError&) {
      // only warned of
    }
    options.push_back(Option::boolean("Apply PC Bias to relative relocations", pc_bias, "-loader-applyArmElfRelocPCBias"));
  }

  void process_elf(Builder& b) const override {
    if (b.language().registers().find("TMode") == nullptr) b.log("WARNING: TMode register not found - Thumb mode not supported");
  }

  [[nodiscard]] std::optional<AddressValue> creating_function(Builder& b, AddressValue address) const override {
    if ((address.offset & 1) != 0) {
      if (b.language().registers().find("TMode") == nullptr) {
        b.log("TMode mode not supported, unable to mark address as Thumb: " + address_text(b, address));
        return address;
      }
      address.offset -= 1;  // aligned
      set_tmode(b, address, 1);
    }
    if (address.offset % 4 == 2) b.log("Function address is two bit aligned (reserved per ARM manual): " + address_text(b, address));
    return address;
  }

  [[nodiscard]] std::optional<AddressValue> evaluate_symbol(Builder& b, const Symbol& s, std::optional<AddressValue> address, bool external) const override {
    if (external || !address || !s.name || s.name->find_first_not_of(" \t\n\v\f\r") == std::string::npos) return address;
    const std::string& name = *s.name;
    const bool tmode = b.language().registers().find("TMode") != nullptr;
    const auto at = b.parse(address->space + ":" + to_hex(address->offset));
    if (!at) return address;
    // Mapping symbols: $t Thumb code, $a ARM code, $d data; none of them kept.
    if (tmode && (name == "$t" || name.starts_with("$t.") || name == "$a" || name.starts_with("$a."))) {
      set_tmode(b, *address, name[1] == 't' ? 1 : 0);
      b.mark_as_code(*at);
      b.set_symbol_address(s, *at);
      return std::nullopt;
    }
    if (name == "$b") {
      // data, left as it is
    } else if (name == "$d" || name.starts_with("$d.")) {
      b.create_undefined_data(*at, static_cast<int>(s.st_size));
      b.set_symbol_address(s, *at);
      return std::nullopt;
    }
    if (s.is_function(false) && (address->offset & 1) != 0 && tmode) {
      address->offset -= 1;
      set_tmode(b, *address, 1);
    }
    return address;
  }

 private:
  static void set_tmode(Builder& b, const AddressValue& at, int value) {
    const std::string text = at.space + ":" + to_hex(at.offset);
    b.apply("register_value", {{"address", Value::text(text)}, {"end", Value::text(text)}, {"register", Value::text("TMode")}, {"value", Value::integer(value)}});
  }
  static std::string address_text(Builder& b, const AddressValue& a) {
    const auto at = b.parse(a.space + ":" + to_hex(a.offset));
    return at ? at->shown() : a.space + ":" + to_hex(a.offset);
  }
};

}  // namespace

std::unique_ptr<Extension> make_arm_extension() { return std::make_unique<ArmExtension>(); }

}  // namespace geryon::loaders::elf
