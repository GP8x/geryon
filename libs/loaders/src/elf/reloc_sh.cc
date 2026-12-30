// SH_ElfRelocationHandler.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// SH_ElfRelocationType.
enum : int {
  R_SH_DIR32 = 1, R_SH_REL32 = 2, R_SH_DIR8WPN = 3, R_SH_IND12W = 4, R_SH_DIR8WPL = 5, R_SH_DIR8WPZ = 6, R_SH_COPY = 162, R_SH_GLOB_DAT = 163,
  R_SH_JMP_SLOT = 164, R_SH_RELATIVE = 165,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }

class ShHandler final : public RelocationHandler {
 public:
  explicit ShHandler(const compat::Profile& profile) : RelocationHandler(profile, "SH_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_SH && elf.is_32bit(); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    std::int32_t addend = i32(c.relocation.r_addend);
    const std::int32_t offset = i32(static_cast<std::int64_t>(c.at.offset));
    const int index = c.relocation.symbol_index();
    const auto get_int = [&] { return static_cast<std::int32_t>(ctx.read(c.at, 4)); };
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    const auto get_short = [&] { return static_cast<std::int32_t>(static_cast<std::int16_t>(ctx.read(c.at, 2))); };
    const auto set_short = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint16_t>(v), 2); };
    switch (c.type) {
      case R_SH_RELATIVE:
        if (ctx.extract_addend()) addend = get_int();
        set_int(i32(ctx.image_base_adjustment() + addend));
        return {RelocStatus::Applied, 4};
      case R_SH_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int32_t s = i32(c.symbol_value);
    int length = 4;
    switch (c.type) {
      case R_SH_DIR32:
        // A section symbol's RELA addend of 0 leaves the partly linked value as the addend.
        if (ctx.extract_addend() || (c.symbol.is_section() && addend == 0)) addend = get_int();
        set_int(i32(static_cast<std::int64_t>(s) + addend));
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_SH_GLOB_DAT:
      case R_SH_JMP_SLOT: set_int(s); break;
      case R_SH_REL32:
        if (ctx.extract_addend() || (c.symbol.is_section() && addend == 0)) addend = get_int();
        set_int(i32(static_cast<std::int64_t>(s) + addend - offset));
        break;
      case R_SH_DIR8WPN:
      case R_SH_DIR8WPZ: {
        const std::int32_t old = get_short();
        if (ctx.extract_addend()) {
          addend = old & 0xff;
          if (c.type == R_SH_DIR8WPN && (addend & 0x80) != 0) addend -= 0x100;
        }
        const std::int32_t v = i32(static_cast<std::int64_t>(s) + addend - offset) >> 1;
        set_short((old & 0xff00) | (v & 0xff));
        length = 2;
        break;
      }
      case R_SH_IND12W: {
        const std::int32_t old = get_short();
        if (ctx.extract_addend()) {
          addend = old & 0xfff;
          if ((addend & 0x800) != 0) addend -= 0x1000;
        }
        const std::int32_t v = i32(static_cast<std::int64_t>(s) + addend - offset) >> 1;
        set_short((old & 0xf000) | (v & 0xfff));
        length = 2;
        break;
      }
      case R_SH_DIR8WPL: {
        const std::int32_t old = get_short();
        if (ctx.extract_addend()) addend = old & 0xff;
        const std::int32_t v = i32(static_cast<std::int64_t>(s) + addend - offset) >> 2;
        set_short((old & 0xff00) | (v & 0xff));
        length = 2;
        break;
      }
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_sh_handler(const compat::Profile& profile) { return std::make_unique<ShHandler>(profile); }

}  // namespace geryon::loaders::elf
