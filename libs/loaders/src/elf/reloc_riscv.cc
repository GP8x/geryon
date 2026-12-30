// RISCV_ElfRelocationHandler, with its context's search for a %pcrel_lo's HI20.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// RISCV_ElfRelocationType.
enum : int {
  R_RISCV_32 = 1, R_RISCV_64 = 2, R_RISCV_RELATIVE = 3, R_RISCV_COPY = 4, R_RISCV_JUMP_SLOT = 5, R_RISCV_BRANCH = 16, R_RISCV_JAL = 17,
  R_RISCV_CALL = 18, R_RISCV_CALL_PLT = 19, R_RISCV_GOT_HI20 = 20, R_RISCV_PCREL_HI20 = 23, R_RISCV_PCREL_LO12_I = 24, R_RISCV_PCREL_LO12_S = 25,
  R_RISCV_HI20 = 26, R_RISCV_LO12_I = 27, R_RISCV_LO12_S = 28, R_RISCV_ADD8 = 33, R_RISCV_ADD16 = 34, R_RISCV_ADD32 = 35, R_RISCV_ADD64 = 36,
  R_RISCV_SUB8 = 37, R_RISCV_SUB16 = 38, R_RISCV_SUB32 = 39, R_RISCV_SUB64 = 40, R_RISCV_RVC_BRANCH = 44, R_RISCV_RVC_JUMP = 45, R_RISCV_RELAX = 51,
  R_RISCV_SUB6 = 52, R_RISCV_SET6 = 53, R_RISCV_SET8 = 54, R_RISCV_SET16 = 55, R_RISCV_SET32 = 56, R_RISCV_32_PCREL = 57,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }

std::int32_t bits(std::int32_t v, int shift, int size) { return (v >> shift) & ((1 << size) - 1); }
std::int32_t sb_imm(std::int32_t v) { return shl(bits(v, 1, 4), 8) | shl(bits(v, 5, 6), 25) | shl(bits(v, 11, 1), 7) | shl(bits(v, 12, 1), 31); }
std::int32_t uj_imm(std::int32_t v) { return shl(bits(v, 1, 10), 21) | shl(bits(v, 11, 1), 20) | shl(bits(v, 12, 8), 12) | shl(bits(v, 20, 1), 31); }
std::int32_t cb_imm(std::int32_t v) {
  return shl(bits(v, 1, 2), 3) | shl(bits(v, 3, 2), 10) | shl(bits(v, 5, 1), 2) | shl(bits(v, 6, 2), 5) | shl(bits(v, 8, 1), 12);
}
std::int32_t cj_imm(std::int32_t v) {
  return shl(bits(v, 1, 3), 3) | shl(bits(v, 4, 1), 11) | shl(bits(v, 5, 1), 2) | shl(bits(v, 6, 1), 7) | shl(bits(v, 7, 1), 6) |
         shl(bits(v, 8, 2), 9) | shl(bits(v, 10, 1), 8) | shl(bits(v, 11, 1), 12);
}
std::int32_t hi20(std::int32_t target) {
  std::int32_t high = target & static_cast<std::int32_t>(0xfffff000);
  if ((target & 0x00000800) == 0x800) high = i32(static_cast<std::int64_t>(high) + 0x1000);  // the low 12 bits are added sign-extended
  return high;
}
std::int32_t lo12(std::int32_t target) { return target & 0x00000fff; }

class RiscvContext final : public RelocationContext {
 public:
  using RelocationContext::RelocationContext;

  /// getHi20Relocation: Arrays.binarySearch on the table as it is, back to the first at that
  /// offset, then on to a PCREL_HI20 or GOT_HI20.
  [[nodiscard]] const Relocation* hi20(const Symbol& s) const {
    const std::vector<Relocation>& r = table_->relocations;
    const auto want = static_cast<std::uint64_t>(s.st_value);
    std::int64_t low = 0, high = static_cast<std::int64_t>(r.size()) - 1, found = -1;
    while (low <= high) {
      const std::int64_t mid = static_cast<std::int64_t>(static_cast<std::uint64_t>(low + high) >> 1);
      const auto at = static_cast<std::uint64_t>(r[static_cast<std::size_t>(mid)].r_offset);
      if (at < want) {
        low = mid + 1;
      } else if (at > want) {
        high = mid - 1;
      } else {
        found = mid;
        break;
      }
    }
    if (found < 0) return nullptr;
    auto i = static_cast<std::size_t>(found);
    while (i > 0 && static_cast<std::uint64_t>(r[i - 1].r_offset) == want) --i;
    for (; i < r.size() && static_cast<std::uint64_t>(r[i].r_offset) == want; ++i) {
      if (r[i].type() == R_RISCV_PCREL_HI20 || r[i].type() == R_RISCV_GOT_HI20) return &r[i];
    }
    return nullptr;
  }
};

class RiscvHandler final : public RelocationHandler {
 public:
  explicit RiscvHandler(const compat::Profile& profile) : RelocationHandler(profile, "RISCV_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_RISCV; }
  [[nodiscard]] int relr_type() const override { return R_RISCV_RELATIVE; }
  [[nodiscard]] std::unique_ptr<RelocationContext> context(Builder& b) const override { return std::make_unique<RiscvContext>(this, b); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    if (!c.relocation.has_addend) return RelocationResult::unsupported();  // only Elf_Rela
    auto& ctx = static_cast<RiscvContext&>(c.context);
    Builder& b = ctx.builder();
    const Header& elf = ctx.elf();
    const std::int64_t addend = c.relocation.r_addend;
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    const std::int64_t base = ctx.image_base_adjustment();
    const int index = c.relocation.symbol_index();
    int length = 4;
    const auto get_int = [&](const Addr& at) { return static_cast<std::int32_t>(ctx.read(at, 4)); };
    const auto set_int = [&](const Addr& at, std::int32_t v) { ctx.write(at, static_cast<std::uint32_t>(v), 4); };
    const auto get_short = [&]() { return static_cast<std::int16_t>(ctx.read(c.at, 2)); };
    const auto set_short = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint16_t>(v), 2); };
    const auto get_byte = [&]() { return static_cast<std::int8_t>(ctx.read(c.at, 1)); };
    const auto set_byte = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint8_t>(v), 1); };
    // getSymbolValueIndirect: the HI20's target, relative to the HI20 itself.
    const auto indirect = [&]() -> std::int32_t {
      const Relocation* hi = ctx.hi20(c.symbol);
      if (hi == nullptr) return 0;
      const std::int64_t target = ctx.symbol_value(ctx.symbol(hi->symbol_index())) + hi->r_addend;
      const std::int64_t at = hi->r_offset + (static_cast<std::int64_t>(c.at.offset) - c.relocation.r_offset);
      return i32(target - at);
    };
    switch (c.type) {
      case R_RISCV_RELATIVE:
        if (elf.is_32bit()) {
          set_int(c.at, i32(base + addend));
        } else {
          ctx.write(c.at, static_cast<std::uint64_t>(base + addend), 8);
          length = 8;
        }
        return {RelocStatus::Applied, length};
      case R_RISCV_PCREL_LO12_S: {
        const std::int32_t target = indirect();
        if (target == 0) {
          mark_error(b, c, "Failed to locate HI20 relocation");
          return RelocationResult::failure();
        }
        set_int(c.at, shl(target & 0x000007f, 25) | (target & 0x00000f80) | (get_int(c.at) & 0x1fff07f));
        return {RelocStatus::Applied, length};
      }
      case R_RISCV_PCREL_LO12_I: {
        const std::int32_t target = indirect();
        if (target == 0) {
          mark_error(b, c, "Failed to locate HI20 relocation");
          return RelocationResult::failure();
        }
        set_int(c.at, shl(target & 0x00000fff, 20) | (get_int(c.at) & 0xfffff));
        return {RelocStatus::Applied, length};
      }
      case R_RISCV_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    const std::int32_t target = i32(addend + s - offset);
    switch (c.type) {
      case R_RISCV_32:
        set_int(c.at, i32(s + addend));
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          if (elf.is_32bit()) apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_RISCV_64:
        ctx.write(c.at, static_cast<std::uint64_t>(s + addend), 8);
        length = 8;
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          if (elf.is_64bit()) apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_RISCV_JUMP_SLOT:
        if (elf.is_32bit()) {
          set_int(c.at, i32(s));
        } else {
          ctx.write(c.at, static_cast<std::uint64_t>(s), 8);
          length = 8;
        }
        break;
      case R_RISCV_BRANCH: set_int(c.at, sb_imm(target) | (get_int(c.at) & ~sb_imm(-1))); break;
      case R_RISCV_JAL: set_int(c.at, uj_imm(target) | (get_int(c.at) & ~uj_imm(-1))); break;
      case R_RISCV_CALL:
      case R_RISCV_CALL_PLT: {
        const Addr next = c.at.add(4);
        set_int(c.at, hi20(target) | (get_int(c.at) & 0xfff));
        set_int(next, shl(lo12(target), 20) | (get_int(next) & 0xfffff));
        length = 8;
        break;
      }
      case R_RISCV_GOT_HI20:
      case R_RISCV_PCREL_HI20: set_int(c.at, hi20(target) | (get_int(c.at) & 0xfff)); break;
      case R_RISCV_HI20: set_int(c.at, i32((addend + s + 0x800) & 0xfffff000) | (get_int(c.at) & 0xfff)); break;
      case R_RISCV_LO12_I: set_int(c.at, shl(i32((addend + s) & 0x00000fff), 20) | (get_int(c.at) & 0xfffff)); break;
      case R_RISCV_LO12_S: {
        const std::int32_t v = i32((addend + s) & 0x00000fff);
        set_int(c.at, shl(v & 0x1f, 7) | shl(v & 0xfe0, 20) | (get_int(c.at) & 0x1fff07f));
        break;
      }
      case R_RISCV_ADD8:
        set_byte(static_cast<std::int8_t>(get_byte() + static_cast<std::int8_t>(s + addend)));
        length = 1;
        break;
      case R_RISCV_ADD16:
        set_short(static_cast<std::int16_t>(get_short() + static_cast<std::int16_t>(s + addend)));
        length = 2;
        break;
      case R_RISCV_ADD32: set_int(c.at, i32(static_cast<std::int64_t>(get_int(c.at)) + i32(s + addend))); break;
      case R_RISCV_ADD64:
        ctx.write(c.at, static_cast<std::uint64_t>(ctx.read_signed(c.at, 8) + (s + addend)), 8);
        length = 8;
        break;
      case R_RISCV_SUB8:
        set_byte(static_cast<std::int8_t>(get_byte() - static_cast<std::int8_t>(s + addend)));
        length = 1;
        break;
      case R_RISCV_SUB16:
        set_short(static_cast<std::int16_t>(get_short() - static_cast<std::int16_t>(s + addend)));
        length = 2;
        break;
      case R_RISCV_SUB32: set_int(c.at, i32(static_cast<std::int64_t>(get_int(c.at)) - i32(s + addend))); break;
      case R_RISCV_SUB64:
        ctx.write(c.at, static_cast<std::uint64_t>(ctx.read_signed(c.at, 8) - (s + addend)), 8);
        length = 8;
        break;
      case R_RISCV_RVC_BRANCH: {
        const auto t = static_cast<std::int16_t>(addend + s - offset);
        set_short(static_cast<std::int16_t>(cb_imm(t) | (get_short() & ~cb_imm(-1))));
        length = 2;
        break;
      }
      case R_RISCV_RVC_JUMP: {
        const auto t = static_cast<std::int16_t>(addend + s - offset);
        set_short(static_cast<std::int16_t>(cj_imm(t) | (get_short() & ~cj_imm(-1))));
        length = 2;
        break;
      }
      case R_RISCV_RELAX: return RelocationResult::skipped();
      case R_RISCV_SUB6: {
        const std::int32_t loc = get_byte();
        const auto v = static_cast<std::int8_t>(s + addend);
        set_byte(static_cast<std::int8_t>((loc & 0xc0) | (((loc & 0x3f) - v) & 0x3f)));
        length = 1;
        break;
      }
      case R_RISCV_SET6: {
        const std::int32_t loc = get_byte();
        const auto v = static_cast<std::int8_t>(s + addend);
        set_byte(static_cast<std::int8_t>((loc & 0xc0) | (v & 0x3f)));
        length = 1;
        break;
      }
      case R_RISCV_SET8:
        set_byte(static_cast<std::int8_t>(s + addend));
        length = 1;
        break;
      case R_RISCV_SET16:
        set_short(0);  // Java writes value8, never set here
        length = 2;
        break;
      case R_RISCV_32_PCREL:
      case R_RISCV_SET32: set_int(c.at, 0); break;  // likewise
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_riscv_handler(const compat::Profile& profile) { return std::make_unique<RiscvHandler>(profile); }

}  // namespace geryon::loaders::elf
