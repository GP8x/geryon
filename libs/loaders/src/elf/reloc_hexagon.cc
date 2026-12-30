// Hexagon_ElfRelocationHandler.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// Hexagon_ElfRelocationType.
enum : int {
  R_HEXAGON_B22_PCREL = 1, R_HEXAGON_LO16 = 4, R_HEXAGON_HI16 = 5, R_HEXAGON_32 = 6, R_HEXAGON_16 = 7, R_HEXAGON_8 = 8, R_HEXAGON_B32_PCREL_X = 16,
  R_HEXAGON_32_PCREL = 31, R_HEXAGON_COPY = 32, R_HEXAGON_GLOB_DAT = 33, R_HEXAGON_JMP_SLOT = 34, R_HEXAGON_RELATIVE = 35, R_HEXAGON_6_PCREL_X = 65,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }
/// Java's >>> on an int.
constexpr std::int32_t ushr(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) >> n); }

class HexagonHandler final : public RelocationHandler {
 public:
  explicit HexagonHandler(const compat::Profile& profile) : RelocationHandler(profile, "Hexagon_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_HEXAGON; }
  [[nodiscard]] int relr_type() const override { return R_HEXAGON_RELATIVE; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const std::int64_t addend = c.relocation.r_addend;
    const std::int32_t offset = i32(static_cast<std::int64_t>(c.at.offset));
    const int index = c.relocation.symbol_index();
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    switch (c.type) {
      case R_HEXAGON_RELATIVE:
        set_int(i32(addend + ctx.image_base_adjustment()));
        return {RelocStatus::Applied, 4};
      case R_HEXAGON_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    std::int32_t value = i32(c.symbol_value + addend);
    std::int32_t mem = static_cast<std::int32_t>(ctx.read(c.at, 4));
    // (int) (Integer.toUnsignedLong(value) - Integer.toUnsignedLong(offset))
    const auto distance = [&] { return static_cast<std::int32_t>(static_cast<std::uint32_t>(value) - static_cast<std::uint32_t>(offset)); };
    int length = 4;
    switch (c.type) {
      case R_HEXAGON_B22_PCREL: {
        std::int32_t dist = distance();
        if (dist < -0x00800000 || dist >= 0x00800000) return RelocationResult::failure();
        mem &= ~0x01ff3ffe;
        dist = ushr(dist, 2);
        mem |= 0x00003ffe & shl(dist, 1);
        mem |= 0x01ff0000 & shl(dist, 3);
        set_int(mem);
        break;
      }
      case R_HEXAGON_HI16:
        value = (value >> 16) & 0xffff;
        [[fallthrough]];
      case R_HEXAGON_LO16:
        mem &= ~0x00c03fff;
        mem |= value & 0x3fff;
        mem |= shl(value & 0xc000, 8);
        set_int(mem);
        break;
      case R_HEXAGON_32:
        set_int(value);
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_HEXAGON_16:
        ctx.write(c.at, static_cast<std::uint16_t>(value), 2);
        length = 2;
        break;
      case R_HEXAGON_8:
        ctx.write(c.at, static_cast<std::uint8_t>(value), 1);
        length = 1;
        break;
      case R_HEXAGON_B32_PCREL_X: {
        // (S + A - P) >> 6
        std::int32_t dist = ushr(distance(), 6);
        mem &= ~0x0fff3fff;
        mem |= dist & 0x3fff;
        dist = ushr(dist, 14);
        mem |= shl(dist, 20);
        set_int(mem);
        break;
      }
      case R_HEXAGON_32_PCREL: set_int(distance()); break;
      case R_HEXAGON_GLOB_DAT:
      case R_HEXAGON_JMP_SLOT: set_int(value); break;
      case R_HEXAGON_6_PCREL_X:
        if ((mem >> 16) == 0x6a49) {  // add Rd5,PacketPC,Uimm32_0712x; others aren't done
          mem &= ~(0x3f << 7);
          mem |= shl(distance() & 0x3f, 7);
          set_int(mem);
          break;
        }
        [[fallthrough]];
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_hexagon_handler(const compat::Profile& profile) { return std::make_unique<HexagonHandler>(profile); }

}  // namespace geryon::loaders::elf
