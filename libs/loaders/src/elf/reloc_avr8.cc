// AVR8_ElfRelocationHandler. A symbol's value is a word offset in its space; the relocation's
// offset is in bytes.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// AVR8_ElfRelocationType.
enum : int {
  R_AVR_32 = 1, R_AVR_7_PCREL = 2, R_AVR_13_PCREL = 3, R_AVR_16 = 4, R_AVR_16_PM = 5, R_AVR_LO8_LDI = 6, R_AVR_HI8_LDI = 7, R_AVR_HH8_LDI = 8,
  R_AVR_LO8_LDI_NEG = 9, R_AVR_HI8_LDI_NEG = 10, R_AVR_HH8_LDI_NEG = 11, R_AVR_LO8_LDI_PM = 12, R_AVR_HI8_LDI_PM = 13, R_AVR_HH8_LDI_PM = 14,
  R_AVR_LO8_LDI_PM_NEG = 15, R_AVR_HI8_LDI_PM_NEG = 16, R_AVR_HH8_LDI_PM_NEG = 17, R_AVR_CALL = 18, R_AVR_LDI = 19, R_AVR_6 = 20, R_AVR_6_ADIW = 21,
  R_AVR_DIFF8 = 30, R_AVR_DIFF16 = 31, R_AVR_DIFF32 = 32, R_AVR_LDS_STS_16 = 33, R_AVR_PORT6 = 34, R_AVR_PORT5 = 35,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }

class Avr8Handler final : public RelocationHandler {
 public:
  explicit Avr8Handler(const compat::Profile& profile) : RelocationHandler(profile, "AVR8_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_AVR; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    if (c.type == R_AVR_DIFF8 || c.type == R_AVR_DIFF16 || c.type == R_AVR_DIFF32) return RelocationResult::skipped();
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int32_t addend = i32(c.relocation.r_addend);  // 0 for REL
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    const std::int32_t old = static_cast<std::int16_t>(ctx.read(c.at, 2));
    const std::int32_t s = i32(c.symbol_value);
    const auto set_short = [&](const Addr& at, std::int32_t v) { ctx.write(at, static_cast<std::uint16_t>(v), 2); };
    // An LDI's 8-bit immediate, split about its register.
    const auto ldi = [&](std::int32_t v) { set_short(c.at, (old & 0xf0f0) | (v & 0xf) | (shl(v, 4) & 0xf00)); };
    // A program-memory byte address, which must be even, as a word address.
    const auto words = [&](std::int32_t v) -> std::optional<std::int32_t> {
      if ((v & 1) == 1) {
        mark_error(b, c, "Relocation out of range");
        return std::nullopt;
      }
      return v >> 1;
    };
    const std::int32_t value = i32(static_cast<std::int64_t>(s) + addend);
    const std::int32_t pm = i32(static_cast<std::int64_t>(shl(s, 1)) + addend);
    int length = 2;
    switch (c.type) {
      case R_AVR_32:
        ctx.write(c.at, static_cast<std::uint32_t>(value), 4);
        break;
      case R_AVR_7_PCREL: {
        const std::int32_t v = i32(static_cast<std::int64_t>(c.symbol_value) * 2 + addend - offset) - 2;  // the branch's PC is 2 on
        if ((v & 1) == 1) {
          mark_error(b, c, "Relocation out of range");
          return RelocationResult::failure();
        }
        if (v > (1 << 7) - 1 || v < -(1 << 7)) {
          mark_error(b, c, "Relocation overflow");
          return RelocationResult::failure();
        }
        set_short(c.at, (old & 0xfc07) | (shl(v >> 1, 3) & 0x3f8));
        break;
      }
      case R_AVR_13_PCREL: {
        std::int32_t v = i32(static_cast<std::int64_t>(c.symbol_value) * 2 + addend - offset) - 2;
        if ((v & 1) == 1) {
          mark_error(b, c, "Relocation out of range");
          return RelocationResult::failure();
        }
        v >>= 1;
        if (v < -2048 || v > 2047) mark_warning(b, c, "Possible relocation error");
        set_short(c.at, (old & 0xf000) | (v & 0xfff));
        break;
      }
      case R_AVR_16: set_short(c.at, value); break;
      case R_AVR_16_PM: set_short(c.at, pm >> 1); break;
      case R_AVR_LO8_LDI: ldi(value); break;
      case R_AVR_HI8_LDI: ldi((value >> 8) & 0xff); break;
      case R_AVR_HH8_LDI: ldi((value >> 16) & 0xff); break;
      case R_AVR_LO8_LDI_NEG: ldi(i32(-static_cast<std::int64_t>(value))); break;
      case R_AVR_HI8_LDI_NEG: ldi((i32(-static_cast<std::int64_t>(value)) >> 8) & 0xff); break;
      case R_AVR_HH8_LDI_NEG: ldi((i32(-static_cast<std::int64_t>(value)) >> 16) & 0xff); break;
      case R_AVR_LO8_LDI_PM:
      case R_AVR_HI8_LDI_PM:
      case R_AVR_HH8_LDI_PM:
      case R_AVR_LO8_LDI_PM_NEG:
      case R_AVR_HI8_LDI_PM_NEG:
      case R_AVR_HH8_LDI_PM_NEG: {
        const bool negate = c.type >= R_AVR_LO8_LDI_PM_NEG;
        const auto w = words(negate ? i32(-static_cast<std::int64_t>(pm)) : pm);
        if (!w) return RelocationResult::failure();
        const int shift = 8 * ((c.type - R_AVR_LO8_LDI_PM) % 3);
        ldi(shift == 0 ? *w : (*w >> shift) & 0xff);
        break;
      }
      case R_AVR_CALL: {
        const auto w = words(pm);
        if (!w) return RelocationResult::failure();
        const std::int32_t high = old | (((*w & 0x10000) | (shl(*w, 3) & 0x1f00000)) >> 16);
        set_short(c.at, high);
        set_short(c.at.add(2), *w);
        length = 4;
        break;
      }
      case R_AVR_LDI:  // data or eeprom
        if ((value & 0xffff) > 255) mark_error(b, c, "Relocation out of range");  // and applied all the same
        ldi((value >> 8) & 0xff);
        break;
      case R_AVR_6:
        if ((value & 0xffff) > 63 || value < 0) mark_error(b, c, "Relocation out of range");
        set_short(c.at, (old & 0xd3f8) | (value & 7) | shl(value & (3 << 3), 7) | shl(value & (1 << 5), 8));
        break;
      case R_AVR_6_ADIW:
        if ((value & 0xffff) > 63 || value < 0) mark_error(b, c, "Relocation out of range");
        set_short(c.at, (old & 0xff30) | (value & 0xf) | shl(value & 0x30, 2));
        break;
      case R_AVR_LDS_STS_16: {
        if ((value & 0xffff) < 0x40 || (value & 0xffff) > 0xbf) mark_error(b, c, "Relocation out of range");
        const std::int32_t v = value & 0x7f;
        set_short(c.at, (old & 0x0f) | shl(v & 0x30, 5) | shl(v & 0x40, 2));
        break;
      }
      case R_AVR_PORT6:
        if ((value & 0xffff) > 0x3f) mark_error(b, c, "Relocation out of range");
        set_short(c.at, (old & 0xf9f0) | shl(value & 0x30, 5) | (value & 0x0f));
        break;
      case R_AVR_PORT5:
        if ((value & 0xffff) > 0x1f) mark_error(b, c, "Relocation out of range");
        set_short(c.at, (old & 0xff07) | shl(value & 0x1f, 3));
        break;
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_avr8_handler(const compat::Profile& profile) { return std::make_unique<Avr8Handler>(profile); }

}  // namespace geryon::loaders::elf
