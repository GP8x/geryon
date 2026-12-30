// Xtensa_ElfRelocationHandler.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// Xtensa_ElfRelocationType.
enum : int {
  R_XTENSA_32 = 1, R_XTENSA_GLOB_DAT = 3, R_XTENSA_JMP_SLOT = 4, R_XTENSA_RELATIVE = 5, R_XTENSA_PLT = 6,
  R_XTENSA_TLSDESC_FN = 50, R_XTENSA_TLS_CALL = 56,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }

class XtensaHandler final : public RelocationHandler {
 public:
  explicit XtensaHandler(const compat::Profile& profile) : RelocationHandler(profile, "Xtensa_ElfRelocationHandler") {}
  /// Java also names EM_XTENSA_OLD (0xabc7), which a short e_machine never equals.
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_XTENSA; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const std::int32_t addend = i32(c.relocation.r_addend);
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    if (c.type == R_XTENSA_RELATIVE) {
      set_int(i32(static_cast<std::int64_t>(i32(ctx.image_base_adjustment())) + addend));
      return {RelocStatus::Applied, 4};
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    switch (c.type) {
      case R_XTENSA_32:
        set_int(i32(static_cast<std::int32_t>(ctx.read(c.at, 4)) + (c.symbol_value + addend)));
        return {RelocStatus::Applied, 4};
      case R_XTENSA_GLOB_DAT:
      case R_XTENSA_JMP_SLOT:
      case R_XTENSA_PLT:
        set_int(i32(static_cast<std::int64_t>(i32(c.symbol_value)) + addend));
        return {RelocStatus::Applied, 4};
      default: break;
    }
    if (c.type >= R_XTENSA_TLSDESC_FN && c.type <= R_XTENSA_TLS_CALL) {
      mark_warning(b, c, "Thread Local Symbol relocation not supported");
    } else {
      // The DIFF family isn't done yet in Java either.
      mark_unhandled(b, c);
    }
    return RelocationResult::unsupported();
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_xtensa_handler(const compat::Profile& profile) { return std::make_unique<XtensaHandler>(profile); }

}  // namespace geryon::loaders::elf
