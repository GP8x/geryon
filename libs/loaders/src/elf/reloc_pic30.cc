// PIC30_ElfRelocationHandler, with its context's halved offsets into unloaded debug sections.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// PIC30_ElfRelocationType.
enum : int {
  R_PIC30_16 = 2, R_PIC30_32 = 3, R_PIC30_FILE_REG_BYTE = 4, R_PIC30_FILE_REG = 5, R_PIC30_FILE_REG_WORD = 6, R_PIC30_FILE_REG_WORD_WITH_DST = 7,
  R_PIC30_WORD = 8, R_PIC30_WORD_TBLOFFSET = 21, R_PIC30_WORD_TBLPAGE = 24, R_PIC30_PCREL_BRANCH = 28,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }

class Pic30Context final : public RelocationContext {
 public:
  using RelocationContext::RelocationContext;

  [[nodiscard]] Addr relocation_address(const Addr& base, std::int64_t offset) const override {
    // A debug section that isn't loaded counts its offsets in bytes of a word-sized space.
    if (!base.base->is_loaded() && (base.space.starts_with(".debug_") || base.space == ".comment")) offset >>= 1;
    return RelocationContext::relocation_address(base, offset);
  }
};

class Pic30Handler final : public RelocationHandler {
 public:
  explicit Pic30Handler(const compat::Profile& profile) : RelocationHandler(profile, "PIC30_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == 118; }  // EM_DSPIC30F
  [[nodiscard]] std::unique_ptr<RelocationContext> context(Builder& b) const override { return std::make_unique<Pic30Context>(this, b); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int32_t addend = i32(c.relocation.r_addend);
    const std::int64_t word = i32(static_cast<std::int64_t>(c.at.word_offset()));
    const auto old = static_cast<std::int32_t>(ctx.read(c.at, 4));
    const std::int32_t old_short = static_cast<std::int16_t>(ctx.read(c.at, 2));
    const std::int32_t s = i32(c.symbol_value);
    const auto set_short = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint16_t>(v), 2); };
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    const auto sum = [](std::int64_t a, std::int64_t b2, std::int64_t c2) { return i32(a + b2 + c2); };
    switch (c.type) {
      case R_PIC30_16:
      case R_PIC30_FILE_REG_WORD: set_short(sum(s, addend, old_short)); return {RelocStatus::Applied, 2};
      case R_PIC30_32: set_int(sum(s, addend, old)); return {RelocStatus::Applied, 4};
      case R_PIC30_FILE_REG_BYTE:
      case R_PIC30_FILE_REG: set_short((sum(s, addend, old_short) & 0x1fff) | (old_short & ~0x1fff)); return {RelocStatus::Applied, 2};
      case R_PIC30_FILE_REG_WORD_WITH_DST:
        set_int(shl(sum(s >> 1, addend, old >> 4) & 0x7fff, 4) | (old & ~0x7fff0));
        return {RelocStatus::Applied, 4};
      case R_PIC30_WORD:
      case R_PIC30_WORD_TBLOFFSET: set_int(shl(sum(s, addend, old >> 4) & 0xffff, 4) | (old & ~0x0ffff0)); return {RelocStatus::Applied, 4};
      case R_PIC30_WORD_TBLPAGE: {
        std::int32_t page = sum(s >> 16, addend, old >> 4) & 0xffff;
        // An EDS variant's DSRPAG is in memory; others may have it, wrongly, among the registers.
        const program::Register* dsrpag = b.language().registers().find("DSRPAG");
        if (dsrpag != nullptr && dsrpag->space != nullptr && dsrpag->space->is_memory()) page |= 0x100;
        set_int(shl(page, 4) | (old & ~0x0ffff0));
        return {RelocStatus::Applied, 4};
      }
      case R_PIC30_PCREL_BRANCH: {
        const std::int32_t v = i32(c.symbol_value - word + old_short - 2);
        set_short(static_cast<std::int32_t>(static_cast<std::uint32_t>(v) >> 1) & 0xffff);
        return {RelocStatus::Applied, 2};
      }
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_pic30_handler(const compat::Profile& profile) { return std::make_unique<Pic30Handler>(profile); }

}  // namespace geryon::loaders::elf
