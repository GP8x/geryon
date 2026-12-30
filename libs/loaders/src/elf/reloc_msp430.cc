// MSP430_ElfRelocationHandler and MSP430X_ElfRelocationHandler: which one by the e_flags machine.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

constexpr std::uint32_t E_MSP430_MACH = 0xff, E_MSP430_MACH_MSP430X = 45;

// MSP430_ElfRelocationType.
enum : int { R_MSP430_32 = 1, R_MSP430_10_PCREL = 2, R_MSP430_16 = 3, R_MSP430_16_BYTE = 5, R_MSP430_16_PCREL_BYTE = 6, R_MSP430_8 = 9 };
// MSP430X_ElfRelocationType.
enum : int {
  R_MSP430_ABS32 = 1, R_MSP430_ABS16 = 2, R_MSP430_ABS8 = 3, R_MSP430_PCR16 = 4, R_MSP430X_PCR20_EXT_SRC = 5, R_MSP430X_PCR20_EXT_DST = 6,
  R_MSP430X_PCR20_EXT_ODST = 7, R_MSP430X_ABS20_EXT_SRC = 8, R_MSP430X_ABS20_EXT_DST = 9, R_MSP430X_ABS20_EXT_ODST = 10, R_MSP430X_ABS20_ADR_SRC = 11,
  R_MSP430X_ABS20_ADR_DST = 12, R_MSP430X_PCR16 = 13, R_MSP430X_PCR20_CALL = 14, R_MSP430X_ABS16 = 15, R_MSP430X_10_PCREL = 19,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }

struct Writer {
  RelocationContext& ctx;
  const Addr& at;
  [[nodiscard]] std::int16_t get_short(int at_plus = 0) const { return static_cast<std::int16_t>(ctx.read(at.add(at_plus), 2)); }
  void set_short(std::int32_t v, int at_plus = 0) const { ctx.write(at.add(at_plus), static_cast<std::uint16_t>(v), 2); }
  /// The 10-bit word displacement of a jump.
  void pcrel10(std::int64_t target) const {
    const auto old = static_cast<std::int16_t>(get_short() & 0xfc00);
    const auto v = static_cast<std::int16_t>((static_cast<std::int16_t>(target) >> 1) & 0x3ff);
    set_short(static_cast<std::int16_t>(old | v));
  }
  /// A 20-bit value: its low 16 bits to `low_at`, its top 4 into the word at the start, at `mask`'s
  /// zeros (shifted there by `shift`).
  void value20(std::int32_t v, int low_at, std::int32_t keep, int shift) const {
    set_short(static_cast<std::int16_t>(v), low_at);
    const std::int32_t high = (v >> 16) & (0xf << shift);
    set_short(static_cast<std::int16_t>((get_short() & keep) | high));
  }
};

class Msp430Handler final : public RelocationHandler {
 public:
  explicit Msp430Handler(const compat::Profile& profile) : RelocationHandler(profile, "MSP430_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override {
    return elf.e_machine == EM_MSP430 && (static_cast<std::uint32_t>(elf.e_flags) & E_MSP430_MACH) != E_MSP430_MACH_MSP430X;
  }

 protected:
  RelocationResult relocate(const Call& c) const override {
    if (handle_unresolved_symbol(c.context, c.relocation, c.at)) return RelocationResult::failure();
    const Writer w{c.context, c.at};
    const std::int64_t s = c.symbol_value, addend = c.relocation.r_addend;  // 0 for REL
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    switch (c.type) {
      case R_MSP430_32: c.context.write(c.at, static_cast<std::uint32_t>(i32(s + addend)), 4); return {RelocStatus::Applied, 4};
      case R_MSP430_10_PCREL: w.pcrel10(s + addend - offset - 2); return {RelocStatus::Applied, 2};
      case R_MSP430_16:
      case R_MSP430_16_BYTE: w.set_short(static_cast<std::int16_t>(s + addend)); return {RelocStatus::Applied, 2};
      case R_MSP430_16_PCREL_BYTE: w.set_short(static_cast<std::int16_t>(s + addend - offset)); return {RelocStatus::Applied, 2};
      case R_MSP430_8: c.context.write(c.at, static_cast<std::uint8_t>(s + addend), 1); return {RelocStatus::Applied, 1};
      default:
        mark_unhandled(c.context.builder(), c);
        return RelocationResult::unsupported();
    }
  }
};

class Msp430xHandler final : public RelocationHandler {
 public:
  explicit Msp430xHandler(const compat::Profile& profile) : RelocationHandler(profile, "MSP430X_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override {
    return elf.e_machine == EM_MSP430 && (static_cast<std::uint32_t>(elf.e_flags) & E_MSP430_MACH) == E_MSP430_MACH_MSP430X;
  }

 protected:
  RelocationResult relocate(const Call& c) const override {
    if (handle_unresolved_symbol(c.context, c.relocation, c.at)) return RelocationResult::failure();
    const Writer w{c.context, c.at};
    const std::int64_t s = c.symbol_value, addend = c.relocation.r_addend;  // 0 for REL
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    switch (c.type) {
      case R_MSP430_ABS32: c.context.write(c.at, static_cast<std::uint32_t>(i32(s + addend)), 4); return {RelocStatus::Applied, 4};
      case R_MSP430_ABS16:
      case R_MSP430X_ABS16: w.set_short(static_cast<std::int16_t>(s + addend)); return {RelocStatus::Applied, 2};
      case R_MSP430_ABS8: c.context.write(c.at, static_cast<std::uint8_t>(s + addend), 1); return {RelocStatus::Applied, 1};
      case R_MSP430_PCR16:
      case R_MSP430X_PCR16: w.set_short(static_cast<std::int16_t>(s + addend - offset)); return {RelocStatus::Applied, 2};
      case R_MSP430X_PCR20_EXT_SRC: w.value20(i32(s + addend - offset - 4), 4, static_cast<std::int16_t>(0xff0f), 4); return {RelocStatus::Applied, 6};
      case R_MSP430X_PCR20_EXT_DST: w.value20(i32(s + addend - offset - 4), 4, static_cast<std::int16_t>(0xfff0), 0); return {RelocStatus::Applied, 6};
      case R_MSP430X_PCR20_EXT_ODST: w.value20(i32(s + addend - offset - 4), 6, static_cast<std::int16_t>(0xfff0), 0); return {RelocStatus::Applied, 8};
      case R_MSP430X_ABS20_EXT_SRC: w.value20(i32(s + addend), 4, static_cast<std::int16_t>(0xff0f), 4); return {RelocStatus::Applied, 6};
      case R_MSP430X_ABS20_EXT_DST: w.value20(i32(s + addend), 4, static_cast<std::int16_t>(0xfff0), 0); return {RelocStatus::Applied, 6};
      case R_MSP430X_ABS20_EXT_ODST: w.value20(i32(s + addend), 6, static_cast<std::int16_t>(0xfff0), 0); return {RelocStatus::Applied, 8};
      case R_MSP430X_ABS20_ADR_SRC:
        // Java masks the top bits with 0xf yet keeps 0xf0ff: as it does.
        w.value20(i32(s + addend), 2, static_cast<std::int16_t>(0xf0ff), 0);
        return {RelocStatus::Applied, 4};
      case R_MSP430X_ABS20_ADR_DST: w.value20(i32(s + addend), 2, static_cast<std::int16_t>(0xfff0), 0); return {RelocStatus::Applied, 4};
      case R_MSP430X_PCR20_CALL: w.value20(i32(s + addend - offset), 2, static_cast<std::int16_t>(0xfff0), 0); return {RelocStatus::Applied, 4};
      case R_MSP430X_10_PCREL: w.pcrel10(s + addend - offset - 2); return {RelocStatus::Applied, 2};
      default:
        mark_unhandled(c.context.builder(), c);
        return RelocationResult::unsupported();
    }
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_msp430_handler(const compat::Profile& profile) { return std::make_unique<Msp430Handler>(profile); }
std::unique_ptr<RelocationHandler> make_msp430x_handler(const compat::Profile& profile) { return std::make_unique<Msp430xHandler>(profile); }

}  // namespace geryon::loaders::elf
