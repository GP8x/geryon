// NDS32_ElfRelocationHandler: HI20 and LO12S0 only, in big-endian instructions.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// NDS32_ElfRelocationType.
enum : int { R_NDS32_HI20_RELA = 26, R_NDS32_LO12S0_RELA = 30, R_NDS32_RELATIVE = 42 };

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }

class Nds32Handler final : public RelocationHandler {
 public:
  explicit Nds32Handler(const compat::Profile& profile) : RelocationHandler(profile, "NDS32_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_NDS32; }
  [[nodiscard]] int relr_type() const override { return R_NDS32_RELATIVE; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    const auto old = static_cast<std::int32_t>(ctx.read(c.at, 4, true));
    const std::int64_t addend = c.relocation.has_addend ? c.relocation.r_addend : 0;
    const std::int32_t value = i32(c.symbol_value + addend);
    switch (c.type) {
      case R_NDS32_HI20_RELA:
        ctx.write(c.at, static_cast<std::uint32_t>((old & static_cast<std::int32_t>(0xfff00000U)) | (value >> 12)), 4, true);
        return {RelocStatus::Applied, 4};
      case R_NDS32_LO12S0_RELA:
        ctx.write(c.at, static_cast<std::uint32_t>((old & static_cast<std::int32_t>(0xfffff000U)) | (value & 0xfff)), 4, true);
        return {RelocStatus::Applied, 4};
      default: return RelocationResult::unsupported();
    }
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_nds32_handler(const compat::Profile& profile) { return std::make_unique<Nds32Handler>(profile); }

}  // namespace geryon::loaders::elf
