// Tricore_ElfRelocationHandler: values placed into the instruction formats' scattered fields.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// Tricore_ElfRelocationType.
enum : int {
  R_TRICORE_32REL = 1, R_TRICORE_32ABS = 2, R_TRICORE_24REL = 3, R_TRICORE_24ABS = 4, R_TRICORE_HI = 6, R_TRICORE_LO = 7, R_TRICORE_LO2 = 8,
  R_TRICORE_18ABS = 9, R_TRICORE_15REL = 11, R_TRICORE_16OFF = 19, R_TRICORE_3POS = 23, R_TRICORE_5POS = 24, R_TRICORE_PCPHI = 25,
  R_TRICORE_PCPLO = 26, R_TRICORE_PCPPAGE = 27, R_TRICORE_PCPOFF = 28, R_TRICORE_PCPTEXT = 29, R_TRICORE_5POS2 = 30, R_TRICORE_COPY = 73,
  R_TRICORE_GLOB_DAT = 74, R_TRICORE_JMP_SLOT = 75, R_TRICORE_RELATIVE = 76, R_TRICORE_BITPOS = 77,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
/// An int literal of Java's widened to a long: sign-extended.
constexpr std::int64_t int_literal(std::uint32_t v) { return static_cast<std::int32_t>(v); }
constexpr std::int64_t shl(std::int64_t v, int n) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(v) << n); }

class TricoreHandler final : public RelocationHandler {
 public:
  explicit TricoreHandler(const compat::Profile& profile) : RelocationHandler(profile, "Tricore_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_TRICORE; }
  [[nodiscard]] int relr_type() const override { return R_TRICORE_RELATIVE; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const std::int64_t addend = c.relocation.has_addend ? c.relocation.r_addend : static_cast<std::int32_t>(ctx.read(c.at, 4));
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    switch (c.type) {
      case R_TRICORE_RELATIVE: return {RelocStatus::Applied, word32(ctx, c.at, i32(static_cast<std::int64_t>(b.image_base_offset()) + addend))};
      case R_TRICORE_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      case R_TRICORE_BITPOS: return RelocationResult::skipped();  // a pseudo relocation
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    int length = -1;
    // S is the symbol's value, A the addend, P where the relocation is.
    switch (c.type) {
      case R_TRICORE_32REL: length = word32(ctx, c.at, s + addend - offset); break;
      case R_TRICORE_32ABS: length = word32(ctx, c.at, s + addend); break;
      case R_TRICORE_24REL: length = rel_b(ctx, c.at, s + addend - offset); break;
      case R_TRICORE_24ABS: length = abs_b(ctx, c.at, s + addend); break;
      case R_TRICORE_HI: length = rlc(ctx, c.at, (s + addend + 0x8000) >> 16); break;
      case R_TRICORE_LO: length = rlc(ctx, c.at, (s + addend) & 0xffff); break;
      case R_TRICORE_LO2: length = bol(ctx, c.at, (s + addend) & 0xffff); break;
      case R_TRICORE_18ABS: length = abs18(ctx, c.at, s + addend); break;
      case R_TRICORE_15REL: length = br(ctx, c.at, s + addend - offset); break;
      case R_TRICORE_16OFF: length = bol(ctx, c.at, s + addend); break;
      case R_TRICORE_3POS: length = pos(ctx, c.at, s + addend, 0xfffffff8LL, 8); break;
      case R_TRICORE_5POS: length = pos(ctx, c.at, s + addend, 0xffffffe0LL, 16); break;
      case R_TRICORE_5POS2: length = pos(ctx, c.at, s + addend, 0xffffffe0LL, 23); break;
      case R_TRICORE_PCPHI: length = word16(ctx, c.at, (s + addend) >> 16); break;
      case R_TRICORE_PCPLO: length = word16(ctx, c.at, (s + addend) & 0xffff); break;
      case R_TRICORE_PCPPAGE: {
        const std::int64_t val = ~0xffff00ffLL & ((s + addend) & 0xff00);
        const std::int32_t iw = (static_cast<std::int16_t>(ctx.read(c.at, 2)) & 0xff) | i32(val & 0xff00);
        ctx.write(c.at, static_cast<std::uint16_t>(iw), 2);
        length = 2;
        break;
      }
      case R_TRICORE_PCPOFF: {
        const std::int64_t val = ~0xffffffc0LL & (((s + addend) >> 2) & 0x3f);
        const std::int32_t iw = (static_cast<std::int16_t>(ctx.read(c.at, 2)) & 0xffc0) | i32(val & 0x3f);
        ctx.write(c.at, static_cast<std::uint16_t>(iw), 2);
        length = 2;
        break;
      }
      case R_TRICORE_PCPTEXT: length = word16(ctx, c.at, ((s + addend) >> 1) & 0xffff); break;
      case R_TRICORE_GLOB_DAT:
      case R_TRICORE_JMP_SLOT:
        // Written, yet with no length given, so marked unhandled all the same, as Java does.
        ctx.write(c.at, static_cast<std::uint32_t>(i32(s)), 4);
        break;
      default: break;
    }
    if (length <= 0) {
      mark_unhandled(b, c);
      return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }

 private:
  [[nodiscard]] static std::int64_t get_int(RelocationContext& ctx, const Addr& at) { return static_cast<std::int32_t>(ctx.read(at, 4)); }
  static int set_int(RelocationContext& ctx, const Addr& at, std::int64_t iw) {
    ctx.write(at, static_cast<std::uint32_t>(i32(iw)), 4);
    return 4;
  }
  static int word32(RelocationContext& ctx, const Addr& at, std::int64_t rv) { return set_int(ctx, at, rv); }
  static int word16(RelocationContext& ctx, const Addr& at, std::int64_t rv) {
    ctx.write(at, static_cast<std::uint16_t>(rv), 2);
    return 2;
  }
  static int rel_b(RelocationContext& ctx, const Addr& at, std::int64_t rv) {
    const std::int64_t val = ~0x00000001LL & rv;
    return set_int(ctx, at, (get_int(ctx, at) & 0xff) | shl(val & 0x1fffe, 15) | ((val & 0x1fe0000) >> 9));
  }
  static int abs_b(RelocationContext& ctx, const Addr& at, std::int64_t rv) {
    const std::int64_t val = ~0x0fe00001LL & rv;
    return set_int(ctx, at, (get_int(ctx, at) & 0xff) | shl(val & 0x1fffe, 15) | ((val & 0x1e0000) >> 9) | ((val & int_literal(0xf0000000U)) >> 16));
  }
  static int bol(RelocationContext& ctx, const Addr& at, std::int64_t rv) {
    const std::int64_t val = ~0xffff0000LL & rv;
    return set_int(ctx, at, (get_int(ctx, at) & 0xffff) | shl(val & 0x3f, 16) | shl(val & 0x3c0, 22) | shl(val & 0xfc00, 12));
  }
  static int br(RelocationContext& ctx, const Addr& at, std::int64_t rv) {
    const std::int64_t val = ~0xffff0000LL & rv;
    return set_int(ctx, at, (get_int(ctx, at) & int_literal(0x8000ffffU)) | shl(val & 0xfffe, 15));
  }
  static int rlc(RelocationContext& ctx, const Addr& at, std::int64_t rv) {
    const std::int64_t val = ~0xffff0000LL & rv;
    return set_int(ctx, at, (get_int(ctx, at) & int_literal(0xf0000fffU)) | shl(val & 0xffff, 12));
  }
  static int abs18(RelocationContext& ctx, const Addr& at, std::int64_t rv) {
    const std::int64_t val = ~0x0fffc000LL & rv;
    return set_int(ctx, at, (get_int(ctx, at) & 0xc000fff) | shl(val & 0x3f, 16) | shl(val & 0x3c0, 22) | shl(val & 0x3c00, 12) |
                                ((val & int_literal(0xf0000000U)) >> 16));
  }
  /// 3POS, 5POS and 5POS2: the value's low bits ORed in at `shift`.
  static int pos(RelocationContext& ctx, const Addr& at, std::int64_t rv, std::int64_t mask, int shift) {
    return set_int(ctx, at, get_int(ctx, at) | shl(~mask & rv, shift));
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_tricore_handler(const compat::Profile& profile) { return std::make_unique<TricoreHandler>(profile); }

}  // namespace geryon::loaders::elf
