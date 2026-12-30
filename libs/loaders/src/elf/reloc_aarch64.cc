// AARCH64_ElfRelocationHandler, with its GOT context.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// AARCH64_ElfRelocationType.
enum : int {
  R_AARCH64_P32_ABS32 = 1, R_AARCH64_P32_ABS16 = 2, R_AARCH64_P32_PREL32 = 3, R_AARCH64_P32_PREL16 = 4,
  R_AARCH64_P32_ADR_PREL_PG_HI21 = 11, R_AARCH64_P32_ADD_ABS_LO12_NC = 12, R_AARCH64_P32_LDST8_ABS_LO12_NC = 13,
  R_AARCH64_P32_LDST16_ABS_LO12_NC = 14, R_AARCH64_P32_LDST32_ABS_LO12_NC = 15, R_AARCH64_P32_LDST64_ABS_LO12_NC = 16,
  R_AARCH64_P32_JUMP26 = 20, R_AARCH64_P32_CALL26 = 21, R_AARCH64_P32_ADR_GOT_PAGE = 26, R_AARCH64_P32_LD32_GOT_LO12_NC = 27,
  R_AARCH64_P32_COPY = 180, R_AARCH64_P32_GLOB_DAT = 181, R_AARCH64_P32_JUMP_SLOT = 182, R_AARCH64_P32_RELATIVE = 183,
  R_AARCH64_ABS64 = 257, R_AARCH64_ABS32 = 258, R_AARCH64_ABS16 = 259, R_AARCH64_PREL64 = 260, R_AARCH64_PREL32 = 261, R_AARCH64_PREL16 = 262,
  R_AARCH64_MOVW_UABS_G0 = 263, R_AARCH64_MOVW_UABS_G0_NC = 264, R_AARCH64_MOVW_UABS_G1 = 265, R_AARCH64_MOVW_UABS_G1_NC = 266,
  R_AARCH64_MOVW_UABS_G2 = 267, R_AARCH64_MOVW_UABS_G2_NC = 268, R_AARCH64_MOVW_UABS_G3 = 269, R_AARCH64_ADR_PREL_PG_HI21 = 275,
  R_AARCH64_ADD_ABS_LO12_NC = 277, R_AARCH64_LDST8_ABS_LO12_NC = 278, R_AARCH64_JUMP26 = 282, R_AARCH64_CALL26 = 283,
  R_AARCH64_LDST16_ABS_LO12_NC = 284, R_AARCH64_LDST32_ABS_LO12_NC = 285, R_AARCH64_LDST64_ABS_LO12_NC = 286,
  R_AARCH64_LDST128_ABS_LO12_NC = 299, R_AARCH64_ADR_GOT_PAGE = 311, R_AARCH64_LD64_GOT_LO12_NC = 312, R_AARCH64_COPY = 1024,
  R_AARCH64_GLOB_DAT = 1025, R_AARCH64_JUMP_SLOT = 1026, R_AARCH64_RELATIVE = 1027,
};

class Aarch64Context final : public GotRelocationContext {
 public:
  using GotRelocationContext::GotRelocationContext;

 protected:
  [[nodiscard]] bool requires_got_entry(const Relocation& r) const override {
    if (!handler_->type_name(r.type())) return false;
    switch (r.type()) {
      case R_AARCH64_P32_ADR_GOT_PAGE:
      case R_AARCH64_P32_LD32_GOT_LO12_NC:
      case R_AARCH64_ADR_GOT_PAGE:
      case R_AARCH64_LD64_GOT_LO12_NC: return true;
      default: return false;
    }
  }
};

std::int64_t page(std::int64_t offset) { return offset & ~std::int64_t{0xfff}; }

class Aarch64Handler final : public RelocationHandler {
 public:
  explicit Aarch64Handler(const compat::Profile& profile) : RelocationHandler(profile, "AARCH64_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_AARCH64; }
  [[nodiscard]] int relr_type() const override { return R_AARCH64_RELATIVE; }
  [[nodiscard]] std::unique_ptr<RelocationContext> context(Builder& b) const override { return std::make_unique<Aarch64Context>(this, b); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const bool big = ctx.big_endian_instructions();
    std::int64_t addend = c.relocation.r_addend;  // 0 for REL
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    const int index = c.relocation.symbol_index();
    bool is64 = true;
    bool overflow_check = true;  // the _NC types don't
    int length = 4;
    // Memory.getInt(addr, bigEndianInstructions): an instruction's 32 bits, signed as Java's int.
    const auto instruction = [&]() { return static_cast<std::int32_t>(ctx.read(c.at, 4, big)); };
    const auto set_instruction = [&](std::int64_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4, big); };
    const auto get_value = [&](bool wide) { return wide ? ctx.read_signed(c.at, 8) : ctx.read_signed(c.at, 4); };
    const auto set_value = [&](std::int64_t v, bool wide) {
      ctx.write(c.at, static_cast<std::uint64_t>(v), wide ? 8 : 4);
      return wide ? 8 : 4;
    };
    switch (c.type) {
      case R_AARCH64_P32_RELATIVE: is64 = false; [[fallthrough]];
      case R_AARCH64_RELATIVE:
        if (ctx.extract_addend()) addend = get_value(is64);
        length = set_value(ctx.image_base_adjustment() + addend, is64);
        return {RelocStatus::Applied, length};
      case R_AARCH64_P32_COPY:
      case R_AARCH64_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    const auto movw = [&](int shift) {
      std::int32_t old = instruction();
      const std::int64_t imm = (s + addend) >> shift;
      old &= ~(0xffff << 5);
      set_instruction(static_cast<std::int64_t>(old) | ((imm & 0xffff) << 5));
      if (overflow_check && imm > 0xffff) mark_error(b, c, "Failed overflow check for immediate value");
    };
    // LD/ST and ADD immediates: (S+A) masked, shifted down by the access size, at bit 10.
    const auto lo12 = [&](std::int32_t mask, int shift) {
      const std::int32_t old = instruction();
      const std::int32_t v = (static_cast<std::int32_t>(s + addend) & mask) >> shift;
      set_instruction(static_cast<std::int64_t>(old) | (static_cast<std::int64_t>(v) << 10));
    };
    switch (c.type) {
      case R_AARCH64_ABS64:
        ctx.write(c.at, static_cast<std::uint64_t>(s + addend), 8);
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        length = 8;
        break;
      case R_AARCH64_ABS32:
      case R_AARCH64_P32_ABS32: ctx.write(c.at, static_cast<std::uint32_t>(s + addend), 4); break;
      case R_AARCH64_ABS16:
      case R_AARCH64_P32_ABS16:
        ctx.write(c.at, static_cast<std::uint16_t>(s + addend), 2);
        length = 2;
        break;
      case R_AARCH64_PREL64:
        ctx.write(c.at, static_cast<std::uint64_t>(s + addend - offset), 8);
        length = 8;
        break;
      case R_AARCH64_PREL32:
      case R_AARCH64_P32_PREL32: ctx.write(c.at, static_cast<std::uint32_t>(s + addend - offset), 4); break;
      case R_AARCH64_PREL16:
      case R_AARCH64_P32_PREL16:
        ctx.write(c.at, static_cast<std::uint16_t>(s + addend - offset), 2);
        length = 2;
        break;
      case R_AARCH64_MOVW_UABS_G0_NC: overflow_check = false; [[fallthrough]];
      case R_AARCH64_MOVW_UABS_G0: movw(0); break;
      case R_AARCH64_MOVW_UABS_G1_NC: overflow_check = false; [[fallthrough]];
      case R_AARCH64_MOVW_UABS_G1: movw(16); break;
      case R_AARCH64_MOVW_UABS_G2_NC: overflow_check = false; [[fallthrough]];
      case R_AARCH64_MOVW_UABS_G2: movw(32); break;
      case R_AARCH64_MOVW_UABS_G3:
        overflow_check = false;
        movw(48);
        break;
      case R_AARCH64_ADR_PREL_PG_HI21:
      case R_AARCH64_P32_ADR_PREL_PG_HI21: {
        const std::int32_t old = instruction();
        std::int64_t v = ((page(s + addend) - page(offset)) >> 12) & 0x1fffff;
        v = static_cast<std::int64_t>(old & static_cast<std::int32_t>(0x9f00001f)) | ((v << 3) & 0xffffe0) | ((v & 0x3) << 29);
        set_instruction(v);
        break;
      }
      case R_AARCH64_ADD_ABS_LO12_NC:
      case R_AARCH64_P32_ADD_ABS_LO12_NC:
      case R_AARCH64_LDST8_ABS_LO12_NC:
      case R_AARCH64_P32_LDST8_ABS_LO12_NC: lo12(0xfff, 0); break;
      case R_AARCH64_JUMP26:
      case R_AARCH64_P32_JUMP26:
      case R_AARCH64_CALL26:
      case R_AARCH64_P32_CALL26: {
        const std::int32_t old = instruction();
        set_instruction(static_cast<std::int64_t>(old) | (((s + addend - offset) >> 2) & 0x03ffffff));
        break;
      }
      case R_AARCH64_LDST16_ABS_LO12_NC:
      case R_AARCH64_P32_LDST16_ABS_LO12_NC: lo12(0xffe, 1); break;
      case R_AARCH64_LDST32_ABS_LO12_NC:
      case R_AARCH64_P32_LDST32_ABS_LO12_NC: lo12(0xffc, 2); break;
      case R_AARCH64_LDST64_ABS_LO12_NC:
      case R_AARCH64_P32_LDST64_ABS_LO12_NC: lo12(0xff8, 3); break;
      case R_AARCH64_LDST128_ABS_LO12_NC: lo12(0xff0, 4); break;
      case R_AARCH64_ADR_GOT_PAGE:
      case R_AARCH64_P32_ADR_GOT_PAGE: {
        const std::int32_t old = instruction();
        const auto entry = static_cast<Aarch64Context&>(ctx).got_entry_address(c.symbol);
        if (!entry) {
          mark_error(b, c, "GOT allocation failure");
          return RelocationResult::failure();
        }
        std::int64_t v = page(static_cast<std::int64_t>(entry->offset)) - page(static_cast<std::int64_t>(c.at.offset));
        v = static_cast<std::int64_t>(static_cast<std::uint64_t>(v & 0x1fffff000LL) >> 12);
        const std::int32_t lo = static_cast<std::int32_t>(v) & 0x3;
        const std::int32_t hi = static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::int32_t>(v)) >> 2);
        set_instruction((static_cast<std::int64_t>(old) & 0x9f00001fLL) | static_cast<std::int64_t>(lo << 29) | static_cast<std::int64_t>(hi << 5));
        break;
      }
      case R_AARCH64_P32_LD32_GOT_LO12_NC:
      case R_AARCH64_LD64_GOT_LO12_NC: {
        const std::int32_t old = instruction();
        const auto entry = static_cast<Aarch64Context&>(ctx).got_entry_address(c.symbol);
        if (!entry) {
          mark_error(b, c, "GOT allocation failure");
          return RelocationResult::failure();
        }
        std::int32_t lo12bits = static_cast<std::int32_t>(entry->offset & 0xfff);
        lo12bits &= c.type == R_AARCH64_P32_LD32_GOT_LO12_NC ? ~0x3 : ~0x7;
        set_instruction((static_cast<std::int64_t>(old) & 0xffc003ffLL) | static_cast<std::int64_t>(lo12bits << 10));
        break;
      }
      case R_AARCH64_P32_GLOB_DAT: is64 = false; [[fallthrough]];
      case R_AARCH64_GLOB_DAT:
        if (ctx.extract_addend()) addend = get_value(is64);
        length = set_value(s + addend, is64);
        break;
      case R_AARCH64_P32_JUMP_SLOT: is64 = false; [[fallthrough]];
      case R_AARCH64_JUMP_SLOT: {
        // Lazy linkage: where the symbol is in the PLT or EXTERNAL, an external function for it.
        const auto block = c.symbol_address ? b.block_at(*c.symbol_address) : std::nullopt;
        const bool plt = block && block->name.starts_with(".plt");
        const bool external = block && block->name == "EXTERNAL";
        if (!plt) length = set_value(s, is64);
        const bool named = c.symbol_name.find_first_not_of(" \t\n\v\f\r") != std::string::npos;
        if ((plt || external) && named && !b.create_external_function_linkage(c.symbol_name, *c.symbol_address, std::nullopt)) {
          mark_error(b, c, "Failed to create external function");
        }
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

std::unique_ptr<RelocationHandler> make_aarch64_handler(const compat::Profile& profile) { return std::make_unique<Aarch64Handler>(profile); }

}  // namespace geryon::loaders::elf
