// SPARC_ElfRelocationHandler, and SPARC64_ElfRelocationHandler, which hands it what it doesn't do.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// SPARC_ElfRelocationType.
enum : int {
  R_SPARC_8 = 1, R_SPARC_16 = 2, R_SPARC_32 = 3, R_SPARC_DISP8 = 4, R_SPARC_DISP16 = 5, R_SPARC_DISP32 = 6, R_SPARC_WDISP30 = 7,
  R_SPARC_WDISP22 = 8, R_SPARC_HI22 = 9, R_SPARC_22 = 10, R_SPARC_13 = 11, R_SPARC_LO10 = 12, R_SPARC_PC10 = 16, R_SPARC_PC22 = 17,
  R_SPARC_COPY = 19, R_SPARC_GLOB_DAT = 20, R_SPARC_JMP_SLOT = 21, R_SPARC_RELATIVE = 22, R_SPARC_UA32 = 23, R_SPARC_10 = 30, R_SPARC_11 = 31,
  R_SPARC_64 = 32, R_SPARC_OLO10 = 33, R_SPARC_HH22 = 34, R_SPARC_HM10 = 35, R_SPARC_LM22 = 36, R_SPARC_PC_HH22 = 37, R_SPARC_PC_HM10 = 38,
  R_SPARC_PC_LM22 = 39, R_SPARC_WDISP16 = 40, R_SPARC_WDISP19 = 41, R_SPARC_7 = 43, R_SPARC_5 = 44, R_SPARC_6 = 45, R_SPARC_DISP64 = 46,
  R_SPARC_HIX22 = 48, R_SPARC_LOX10 = 49, R_SPARC_H44 = 50, R_SPARC_M44 = 51, R_SPARC_L44 = 52, R_SPARC_REGISTER = 53, R_SPARC_UA64 = 54,
  R_SPARC_UA16 = 55, R_SPARC_H34 = 85, R_SPARC_SIZE64 = 87,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
/// Java's >>> on a long.
constexpr std::int64_t ushr(std::int64_t v, int n) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(v) >> n); }

class SparcHandler : public RelocationHandler {
 public:
  explicit SparcHandler(const compat::Profile& profile) : RelocationHandler(profile, "SPARC_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override {
    return (elf.e_machine == EM_SPARC || elf.e_machine == EM_SPARC32PLUS || elf.e_machine == EM_SPARCV9) && elf.is_32bit();
  }

 protected:
  SparcHandler(const compat::Profile& profile, std::string_view java_class) : RelocationHandler(profile, java_class) {}

  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const std::int64_t addend = c.relocation.r_addend;
    const auto pc = static_cast<std::int64_t>(c.at.offset);
    std::int32_t old = static_cast<std::int32_t>(ctx.read(c.at, 4));
    const auto set_int = [&](const Addr& at, std::int32_t v) { ctx.write(at, static_cast<std::uint32_t>(v), 4); };
    switch (c.type) {
      case R_SPARC_RELATIVE:
        set_int(c.at, i32(ctx.image_base_adjustment() + addend));
        return {RelocStatus::Applied, 4};
      case R_SPARC_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    // The field under the mask takes the value; the rest of the word stays.
    const auto field = [&](std::int64_t value, std::int32_t mask) { set_int(c.at, (old & ~mask) | i32(value & mask)); };
    switch (c.type) {
      case R_SPARC_8: field(s + addend, 0xff); break;
      case R_SPARC_16: field(s + addend, 0xffff); break;
      case R_SPARC_32:
      case R_SPARC_UA32: set_int(c.at, i32(s + addend)); break;
      case R_SPARC_DISP8: field(s + addend - pc, 0xff); break;
      case R_SPARC_DISP16: field(s + addend - pc, 0xffff); break;
      case R_SPARC_DISP32: set_int(c.at, i32(s + addend - pc)); break;
      case R_SPARC_WDISP30: field(ushr(s + addend - pc, 2), 0x3fffffff); break;
      case R_SPARC_WDISP22: field(ushr(s + addend - pc, 2), 0x003fffff); break;
      case R_SPARC_HI22:
      case R_SPARC_LM22: field(ushr(s + addend, 10), 0x003fffff); break;
      case R_SPARC_22: field(s + addend, 0x003fffff); break;
      case R_SPARC_13: field(s + addend, 0x1fff); break;
      case R_SPARC_LO10:
      case R_SPARC_10: field(s + addend, 0x3ff); break;
      case R_SPARC_PC10: field(s + addend - pc, 0x3ff); break;
      case R_SPARC_PC22:
      case R_SPARC_PC_LM22: field((s + addend - pc) >> 10, 0x003fffff); break;
      case R_SPARC_JMP_SLOT: {
        // sethi %hi(x),g1; jmpl g1+%lo(x); nop
        const std::int64_t v = s + addend;
        set_int(c.at, i32(0x03000000LL | (v >> 10)));
        set_int(c.at.add(4), i32(static_cast<std::int64_t>(static_cast<std::int32_t>(0x81c06000U)) | (v & 0x3ff)));
        set_int(c.at.add(8), 0x01000000);
        break;
      }
      case R_SPARC_GLOB_DAT: set_int(c.at, i32(s)); break;
      case R_SPARC_11: field(s + addend, 0x7ff); break;
      case R_SPARC_HH22: field((s + addend) >> 42, 0x003fffff); break;
      case R_SPARC_HM10: field((s + addend) >> 32, 0x3ff); break;
      case R_SPARC_PC_HH22: field((s + addend - pc) >> 42, 0x003fffff); break;
      case R_SPARC_PC_HM10: field((s + addend - pc) >> 32, 0x3ff); break;
      case R_SPARC_WDISP16: {
        const std::int64_t v = ushr(s + addend - pc, 2);
        set_int(c.at, (old & 0x303fff) | i32(((v & 0xc000) << 6) | (v & 0x3fff)));
        break;
      }
      case R_SPARC_WDISP19: field(ushr(s + addend - pc, 2), 0x0007ffff); break;
      case R_SPARC_7: field(s + addend, 0x7f); break;
      case R_SPARC_5: field(s + addend, 0x1f); break;
      case R_SPARC_6: field(s + addend, 0x3f); break;
      case R_SPARC_HIX22: field(((s + addend) ^ -1) >> 10, 0x003fffff); break;
      case R_SPARC_LOX10: field(((s + addend) & 0x3ff) | 0x1c00, 0x1fff); break;
      case R_SPARC_H44: field((s + addend) >> 22, 0x003fffff); break;
      case R_SPARC_M44: field((s + addend) >> 12, 0x3ff); break;
      case R_SPARC_L44: field(s + addend, 0xfff); break;
      case R_SPARC_UA16: field(s + addend, 0xffff); break;
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, 4};
  }
};

class Sparc64Handler final : public SparcHandler {
 public:
  explicit Sparc64Handler(const compat::Profile& profile) : SparcHandler(profile, "SPARC64_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_SPARCV9 && elf.is_64bit(); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const std::int64_t addend = c.relocation.r_addend;
    const auto pc = static_cast<std::int64_t>(c.at.offset);
    const std::int32_t old = static_cast<std::int32_t>(ctx.read(c.at, 4));
    const auto set_int = [&](const Addr& at, std::int32_t v) { ctx.write(at, static_cast<std::uint32_t>(v), 4); };
    const auto set_long = [&](std::int64_t v) { ctx.write(c.at, static_cast<std::uint64_t>(v), 8); };
    switch (c.type) {
      case R_SPARC_RELATIVE:
        set_long(ctx.image_base_adjustment() + addend);
        return {RelocStatus::Applied, 8};
      case R_SPARC_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      case R_SPARC_SIZE64:
        set_long(c.symbol.st_size + addend);  // and on, to be marked unhandled below, as Java does
        break;
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    const auto field = [&](std::int64_t value, std::int32_t mask) { set_int(c.at, (old & ~mask) | i32(value & mask)); };
    switch (c.type) {
      case R_SPARC_HI22:
        field(i32(ushr(s + addend, 10)), 0x003fffff);
        return {RelocStatus::Applied, 4};
      case R_SPARC_OLO10:
        field(static_cast<std::int64_t>(i32((s + addend) & 0x3ff)) + i32((c.relocation.r_info << 32) >> 40), 0x1fff);
        return {RelocStatus::Applied, 4};
      case R_SPARC_GLOB_DAT:
      case R_SPARC_64:
      case R_SPARC_UA64:
      case R_SPARC_REGISTER: set_long(s + addend); break;
      case R_SPARC_DISP64: set_long(s + addend - pc); break;
      case R_SPARC_H34:
        field(i32(ushr(s + addend, 12)), 0x003fffff);
        return {RelocStatus::Applied, 4};
      case R_SPARC_JMP_SLOT: {
        // sethi %hh(x),g1; sethi %lm(x),g5; or g1,%hm(x),g1; or g5,%lo(x),g5; sllx g1,32,g1; jmpl g1+g5; nop
        const std::int64_t v = s + addend;
        set_int(c.at, i32(0x03000000LL | (v >> 42)));
        set_int(c.at.add(4), i32(0x0b000000LL | (v >> 10)));  // Java's & 0xffffffff is an int's, so all of it
        set_int(c.at.add(8), i32(static_cast<std::int64_t>(static_cast<std::int32_t>(0x82106000U)) | ((v >> 32) & 0x3ff)));
        set_int(c.at.add(12), i32(static_cast<std::int64_t>(static_cast<std::int32_t>(0x8a116000U)) | (v & 0x3ff)));
        set_int(c.at.add(16), static_cast<std::int32_t>(0x83287020U));
        set_int(c.at.add(20), static_cast<std::int32_t>(0x81c04005U));
        set_int(c.at.add(24), 0x01000000);
        break;
      }
      default: return SparcHandler::relocate(c);
    }
    return {RelocStatus::Applied, 8};
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_sparc_handler(const compat::Profile& profile) { return std::make_unique<SparcHandler>(profile); }
std::unique_ptr<RelocationHandler> make_sparc64_handler(const compat::Profile& profile) { return std::make_unique<Sparc64Handler>(profile); }

}  // namespace geryon::loaders::elf
