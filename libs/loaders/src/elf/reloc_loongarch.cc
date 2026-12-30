// Loongarch_ElfRelocationHandler.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// Loongarch_ElfRelocationType.
enum : int {
  R_LARCH_32 = 1, R_LARCH_64 = 2, R_LARCH_RELATIVE = 3, R_LARCH_COPY = 4, R_LARCH_JUMP_SLOT = 5, R_LARCH_TLS_DTPMOD32 = 6, R_LARCH_TLS_DTPMOD64 = 7,
  R_LARCH_TLS_DTPREL32 = 8, R_LARCH_TLS_DTPREL64 = 9, R_LARCH_TLS_TPREL32 = 10, R_LARCH_TLS_TPREL64 = 11, R_LARCH_IRELATIVE = 12, R_LARCH_ADD8 = 47,
  R_LARCH_ADD16 = 48, R_LARCH_ADD24 = 49, R_LARCH_ADD32 = 50, R_LARCH_ADD64 = 51, R_LARCH_SUB8 = 52, R_LARCH_SUB16 = 53, R_LARCH_SUB24 = 54,
  R_LARCH_SUB32 = 55, R_LARCH_SUB64 = 56,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }

class LoongarchHandler final : public RelocationHandler {
 public:
  explicit LoongarchHandler(const compat::Profile& profile) : RelocationHandler(profile, "Loongarch_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_LOONGARCH; }
  [[nodiscard]] int relr_type() const override { return R_LARCH_RELATIVE; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const Header& elf = ctx.elf();
    const std::int64_t addend = c.relocation.has_addend ? c.relocation.r_addend : ctx.read_signed(c.at, elf.is_32bit() ? 4 : 8);
    const std::int64_t base = ctx.image_base_adjustment();
    const int index = c.relocation.symbol_index();
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    const auto set_long = [&](std::int64_t v) { ctx.write(c.at, static_cast<std::uint64_t>(v), 8); };
    // A word: an int's on 32-bit, a long's on 64-bit.
    const auto set_word = [&](std::int64_t v) -> int {
      if (elf.is_32bit()) {
        set_int(i32(v));
        return 4;
      }
      set_long(v);
      return 8;
    };
    switch (c.type) {
      case R_LARCH_RELATIVE:
      case R_LARCH_IRELATIVE: return {RelocStatus::Applied, set_word(base + addend)};
      case R_LARCH_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    int length = 4;
    // getBytes' 3 bytes, as Java reads them back: ((b2 << 8) + b1) << (8 + b0), the shift's count
    // being an int's.
    const auto get24 = [&] {
      std::int32_t v[3];
      for (int i = 0; i < 3; ++i) v[i] = static_cast<std::int8_t>(ctx.read(c.at.add(i), 1));
      return static_cast<std::int32_t>(static_cast<std::uint32_t>((v[2] << 8) + v[1]) << ((8 + v[0]) & 31));
    };
    const auto set24 = [&](std::int32_t v) {
      for (int i = 0; i < 3; ++i) ctx.write(c.at.add(i), static_cast<std::uint8_t>(v >> (8 * i)), 1);
    };
    switch (c.type) {
      case R_LARCH_32:
        set_int(i32(s + addend));
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          if (elf.is_32bit()) apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_LARCH_64:
        set_long(s + addend);
        length = 8;
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          if (elf.is_64bit()) apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_LARCH_JUMP_SLOT: length = set_word(s); break;
      case R_LARCH_TLS_DTPMOD32:
      case R_LARCH_TLS_DTPMOD64:
      case R_LARCH_TLS_DTPREL32:
      case R_LARCH_TLS_DTPREL64:
      case R_LARCH_TLS_TPREL32:
      case R_LARCH_TLS_TPREL64: mark_warning(b, c, "Thread Local Symbol relocation not supported"); return RelocationResult::unsupported();
      case R_LARCH_ADD8:
      case R_LARCH_SUB8: {
        const auto old = static_cast<std::int8_t>(ctx.read(c.at, 1));
        const int sign = c.type == R_LARCH_ADD8 ? 1 : -1;
        ctx.write(c.at, static_cast<std::uint8_t>(old + sign * static_cast<std::int8_t>(s) + sign * static_cast<std::int8_t>(addend)), 1);
        length = 1;
        break;
      }
      case R_LARCH_ADD16:
      case R_LARCH_SUB16: {
        const auto old = static_cast<std::int16_t>(ctx.read(c.at, 2));
        const int sign = c.type == R_LARCH_ADD16 ? 1 : -1;
        ctx.write(c.at, static_cast<std::uint16_t>(old + sign * static_cast<std::int16_t>(s) + sign * static_cast<std::int16_t>(addend)), 2);
        length = 2;
        break;
      }
      case R_LARCH_ADD24:
        set24(i32(static_cast<std::int64_t>(get24()) + i32(s) + i32(addend)));
        length = 3;
        break;
      case R_LARCH_SUB24:
        set24(i32(static_cast<std::int64_t>(get24()) - i32(s) - i32(addend)));
        length = 3;
        break;
      case R_LARCH_ADD32: set_int(i32(static_cast<std::int64_t>(static_cast<std::int32_t>(ctx.read(c.at, 4))) + i32(s) + i32(addend))); break;
      case R_LARCH_SUB32: set_int(i32(static_cast<std::int64_t>(static_cast<std::int32_t>(ctx.read(c.at, 4))) - i32(s) - i32(addend))); break;
      case R_LARCH_ADD64:
        set_long(static_cast<std::int64_t>(static_cast<std::uint64_t>(ctx.read_signed(c.at, 8)) + static_cast<std::uint64_t>(s) + static_cast<std::uint64_t>(addend)));
        length = 8;
        break;
      case R_LARCH_SUB64:
        set_long(static_cast<std::int64_t>(static_cast<std::uint64_t>(ctx.read_signed(c.at, 8)) - static_cast<std::uint64_t>(s) - static_cast<std::uint64_t>(addend)));
        length = 8;
        break;
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_loongarch_handler(const compat::Profile& profile) { return std::make_unique<LoongarchHandler>(profile); }

}  // namespace geryon::loaders::elf
