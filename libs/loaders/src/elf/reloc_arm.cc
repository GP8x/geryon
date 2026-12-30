// ARM_ElfRelocationHandler, with its context's PC bias.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// ARM_ElfRelocationType.
enum : int {
  R_ARM_PC24 = 1, R_ARM_ABS32 = 2, R_ARM_REL32 = 3, R_ARM_LDR_PC_G0 = 4, R_ARM_ABS16 = 5, R_ARM_ABS12 = 6, R_ARM_ABS_8 = 8, R_ARM_THM_CALL = 10,
  R_ARM_THM_PC8 = 11, R_ARM_COPY = 20, R_ARM_GLOB_DAT = 21, R_ARM_JUMP_SLOT = 22, R_ARM_RELATIVE = 23, R_ARM_PLT32 = 27, R_ARM_CALL = 28,
  R_ARM_JUMP24 = 29, R_ARM_THM_JUMP24 = 30, R_ARM_PREL31 = 42, R_ARM_MOVW_ABS_NC = 43, R_ARM_MOVT_ABS = 44, R_ARM_THM_MOVW_ABS_NC = 47,
  R_ARM_THM_MOVT_ABS = 48, R_ARM_THM_MOVW_PREL_NC = 49, R_ARM_THM_MOVT_PREL = 50, R_ARM_THM_MOVW_BREL_NC = 87, R_ARM_THM_MOVT_BREL = 88,
  R_ARM_THM_MOVW_BREL = 89, R_ARM_THM_JUMP11 = 102, R_ARM_THM_JUMP8 = 103,
};

/// Java's int: what a long or an int expression comes to, wrapped.
constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
/// Java's int << n.
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }

class ArmContext final : public RelocationContext {
 public:
  ArmContext(const RelocationHandler* handler, Builder& b)
      : RelocationContext(handler, b), apply_pc_bias_(loaders::option_bool(b.options(), "Apply PC Bias to relative relocations", false)) {}
  /// getPcBias: what the PC reads ahead, if the option says relocations don't include it.
  [[nodiscard]] int pc_bias(bool thumb) const { return apply_pc_bias_ ? (thumb ? 4 : 8) : 0; }

 private:
  bool apply_pc_bias_;
};

class ArmHandler final : public RelocationHandler {
 public:
  explicit ArmHandler(const compat::Profile& profile) : RelocationHandler(profile, "ARM_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_ARM; }
  [[nodiscard]] int relr_type() const override { return R_ARM_RELATIVE; }
  [[nodiscard]] std::unique_ptr<RelocationContext> context(Builder& b) const override { return std::make_unique<ArmContext>(this, b); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    auto& ctx = static_cast<ArmContext&>(c.context);
    Builder& b = ctx.builder();
    const bool big = ctx.big_endian_instructions();
    std::int64_t addend = c.relocation.r_addend;  // 0 for REL
    const std::int64_t offset = static_cast<std::uint32_t>(c.at.offset);
    const int index = c.relocation.symbol_index();
    std::int32_t value = 0;
    int length = 4;
    const auto get_int = [&]() { return static_cast<std::int32_t>(ctx.read(c.at, 4)); };
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    const auto get_insn = [&]() { return static_cast<std::int32_t>(ctx.read(c.at, 4, big)); };
    const auto set_insn = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4, big); };
    const auto get_half = [&](const Addr& at) { return static_cast<std::int16_t>(ctx.read(at, 2, big)); };
    const auto set_half = [&](const Addr& at, std::int32_t v) { ctx.write(at, static_cast<std::uint16_t>(v), 2, big); };
    switch (c.type) {
      case R_ARM_RELATIVE:
        if (ctx.extract_addend()) addend = get_int();
        set_int(i32(ctx.image_base_adjustment()) + i32(addend));
        return {RelocStatus::Applied, length};
      case R_ARM_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    // isThumb: (value % 1) == 1, which never is.
    const bool thumb = c.symbol.is_function(false) && (c.symbol.st_value % 1) == 1;
    switch (c.type) {
      case R_ARM_PC24: {
        const std::int32_t old = get_insn();
        if (ctx.extract_addend()) addend = shl(old, 8) >> 6;  // sign-extended, times 4
        value = i32(s + addend);
        value = i32(value - (offset + ctx.pc_bias(false)));
        if ((old & static_cast<std::int32_t>(0xf0000000)) == static_cast<std::int32_t>(0xf0000000)) {
          value = (old & static_cast<std::int32_t>(0xfe000000)) | shl((value >> 1) & 1, 24) | ((value >> 2) & 0x00ffffff);  // BLX: bit 24 the half-word
        } else {
          value = (old & static_cast<std::int32_t>(0xff000000)) | ((value >> 2) & 0x00ffffff);
        }
        set_insn(value);
        break;
      }
      case R_ARM_ABS32:
        if (ctx.extract_addend()) addend = get_int();
        value = i32(s + addend);
        if (thumb) value |= 1;
        set_int(value);
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_ARM_REL32:
        if (ctx.extract_addend()) addend = get_int();
        value = i32(s + addend);
        value = i32(value - offset);
        if (thumb) value |= 1;
        set_int(value);
        break;
      case R_ARM_PREL31: {
        const std::int32_t old = get_int();
        if (ctx.extract_addend()) addend = shl(old, 1) >> 1;
        value = i32(s + addend);
        value = i32(value - offset);
        if (thumb) value |= 1;
        value = i32(static_cast<std::int64_t>(value & 0x7fffffff) + (old & static_cast<std::int32_t>(0x80000000)));
        set_int(value);
        break;
      }
      case R_ARM_LDR_PC_G0: {
        const std::int32_t old = get_insn();
        value = i32(s + addend);
        value = i32(value - (offset + ctx.pc_bias(false)));
        value = (old & static_cast<std::int32_t>(0xff7ff000)) | shl(~(value >> 31) & 1, 23) | ((value >> 2) & 0xfff);
        set_insn(value);
        break;
      }
      case R_ARM_ABS16:
        ctx.write(c.at, static_cast<std::uint16_t>(s + addend), 2);
        length = 2;
        break;
      case R_ARM_ABS12: {
        const std::int32_t old = get_insn();
        value = i32(s + addend);
        set_insn((old & static_cast<std::int32_t>(0xfffff000)) | (value & 0x00000fff));
        break;
      }
      case R_ARM_ABS_8:
        ctx.write(c.at, static_cast<std::uint8_t>(s + addend), 1);
        length = 1;
        break;
      case R_ARM_THM_JUMP24:
      case R_ARM_THM_CALL: {
        value = i32(s + addend);
        value = i32(value - offset);  // the old value added below has the PC's 4
        const Addr low_at = c.at.add(2);
        const std::int16_t high = get_half(c.at), low = get_half(low_at);
        const bool blx = (low & 0x1000) == 0;
        const std::int32_t sign = (high & (1 << 10)) >> 10;
        const std::int32_t upper = high & 0x3ff, lower = low & 0x7ff;
        const std::int32_t j1 = (low & (1 << 13)) >> 13, j2 = (low & (1 << 11)) >> 11;
        const std::int32_t i1 = j1 != sign ? 0 : 1, i2 = j2 != sign ? 0 : 1;
        std::int32_t original = shl(i1, 23) | shl(i2, 22) | shl(upper, 12) | shl(lower, 1);
        original = i32(static_cast<std::int64_t>(original | shl(sign ^ 1, 24)) - (1 << 24));
        value = i32(static_cast<std::int64_t>(value) + original);
        value = value >> 1;
        const std::int32_t new_high = static_cast<std::int16_t>((high & 0xf800) | ((value >> 11) & 0x00007ff));
        std::int32_t new_low = static_cast<std::int16_t>((low & 0xf800) | (value & 0x00007ff));
        if (blx) new_low = static_cast<std::int16_t>(new_low & 0xfffe);
        set_half(c.at, new_high);
        set_half(low_at, new_low);
        break;
      }
      case R_ARM_THM_PC8: {
        const std::int16_t old = get_half(c.at);
        value = i32(s + addend);
        value = i32(value - (offset + ctx.pc_bias(true)));
        value = value >> 1;
        set_half(c.at, static_cast<std::int16_t>((old & 0xff00) | (value & 0x00ff)));
        length = 2;
        break;
      }
      case R_ARM_GLOB_DAT:
        if (ctx.extract_addend()) addend = get_int();
        value = i32(s + addend);
        if (thumb) value |= 1;
        set_int(value);
        break;
      case R_ARM_JUMP_SLOT: {
        const auto block = c.symbol_address ? b.block_at(*c.symbol_address) : std::nullopt;
        const bool plt = block && block->name.starts_with(".plt");
        const bool external = block && block->name == "EXTERNAL";
        if (!plt) set_int(i32(s));
        if ((plt || external) && !b.create_external_function_linkage(c.symbol_name, *c.symbol_address, std::nullopt)) {
          mark_error(b, c, "Failed to create external function");
        }
        break;
      }
      case R_ARM_JUMP24:
      case R_ARM_CALL:
      case R_ARM_PLT32: {
        const std::int32_t old = get_insn();
        if (ctx.extract_addend()) addend = shl(old, 8) >> 6;
        value = i32(s + addend);
        value = i32(value - (offset + ctx.pc_bias(false)));
        if ((old & static_cast<std::int32_t>(0xff000000)) == static_cast<std::int32_t>(0xfb000000)) {
          value = (old & static_cast<std::int32_t>(0xfe000000)) | shl((value >> 1) & 1, 24) | ((value >> 2) & 0x00ffffff);
        } else {
          value = (old & static_cast<std::int32_t>(0xff000000)) | ((value >> 2) & 0x00ffffff);
        }
        set_insn(value);
        break;
      }
      case R_ARM_MOVW_ABS_NC:
      case R_ARM_MOVT_ABS: {
        std::int32_t old = get_insn();
        value = old;
        old = ((old & 0xf0000) >> 4) | (old & 0xfff);
        old = (old ^ 0x8000) - 0x8000;
        old = i32(static_cast<std::int64_t>(old) + s);
        if (c.type == R_ARM_MOVT_ABS) old >>= 16;
        value &= static_cast<std::int32_t>(0xfff0f000);
        value |= shl(old & 0xf000, 4) | (old & 0x0fff);
        set_insn(value);
        break;
      }
      case R_ARM_THM_MOVW_ABS_NC:
      case R_ARM_THM_MOVT_ABS:
      case R_ARM_THM_MOVW_PREL_NC:
      case R_ARM_THM_MOVT_PREL:
      case R_ARM_THM_MOVW_BREL_NC:
      case R_ARM_THM_MOVW_BREL:
      case R_ARM_THM_MOVT_BREL: {
        // Two halves, the low one sign-extended into the high as Java's |= of a short does.
        const Addr low_at = c.at.add(2);
        std::int32_t old = shl(get_half(c.at), 16);
        old |= static_cast<std::int32_t>(get_half(low_at));
        if (ctx.extract_addend()) {
          std::int64_t a = (old >> 4) & 0xf000;
          a |= (old >> 15) & 0x0800;
          a |= (old >> 4) & 0x0700;
          a |= old & 0x00ff;
          addend = (a ^ 0x8000) - 0x8000;
        }
        std::int32_t v = i32(s + addend);
        if (c.type == R_ARM_THM_MOVW_PREL_NC || c.type == R_ARM_THM_MOVT_PREL) v = i32(v - (offset + ctx.pc_bias(true)));
        if (c.type == R_ARM_THM_MOVT_ABS || c.type == R_ARM_THM_MOVT_PREL || c.type == R_ARM_THM_MOVT_BREL) v >>= 16;
        value = old & static_cast<std::int32_t>(0xfbf08f00);
        value |= shl(v & 0xf000, 4);
        value |= shl(v & 0x0800, 15);
        value |= shl(v & 0x0700, 4);
        value |= v & 0x00ff;
        set_half(c.at, static_cast<std::int16_t>(value >> 16));
        set_half(low_at, static_cast<std::int16_t>(value));
        break;
      }
      case R_ARM_THM_JUMP11: {
        const std::int32_t old = get_half(c.at);
        if (ctx.extract_addend()) addend = shl(old, 21) >> 20;  // sign-extended, times 2
        value = i32(s + addend);
        value = i32(value - (offset + ctx.pc_bias(true)));
        set_half(c.at, (old & 0x0000f800) | ((value >> 1) & 0x000007ff));
        length = 2;
        break;
      }
      case R_ARM_THM_JUMP8: {
        const std::int32_t old = get_half(c.at);
        if (ctx.extract_addend()) addend = shl(old, 24) >> 23;
        value = i32(s + addend);
        value = i32(value - (offset + ctx.pc_bias(true)));
        set_half(c.at, (old & 0x0000ff00) | ((value >> 1) & 0x000000ff));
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

std::unique_ptr<RelocationHandler> make_arm_handler(const compat::Profile& profile) { return std::make_unique<ArmHandler>(profile); }

}  // namespace geryon::loaders::elf
