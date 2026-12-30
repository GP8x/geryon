// AVR32_ElfRelocationHandler, with the constant pool blocks it makes for what a CPENT points
// outside memory.

#include "../items.hh"
#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// AVR32_ElfRelocationType.
enum : int {
  R_AVR32_32 = 1, R_AVR32_DIFF32 = 7, R_AVR32_22H_PCREL = 18, R_AVR32_11H_PCREL = 23, R_AVR32_9H_PCREL = 25, R_AVR32_32_CPENT = 36,
  R_AVR32_CPCALL = 37, R_AVR32_9W_CP = 39, R_AVR32_ALIGN = 43,
};

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }
/// Java's >>> on a long.
constexpr std::int64_t ushr(std::int64_t v, int n) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(v) >> n); }

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class Avr32Handler final : public RelocationHandler {
 public:
  explicit Avr32Handler(const compat::Profile& profile) : RelocationHandler(profile, "AVR32_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_AVR32; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t addend = i32(c.relocation.r_addend);  // 0 for REL; used as Java's (int) addend
    const std::int64_t offset = i32(static_cast<std::int64_t>(c.at.offset));
    const std::int64_t s = c.symbol_value;
    const auto old = static_cast<std::int32_t>(ctx.read(c.at, 4));
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    // AVR32_ElfRelocationType declares EF_AVR32_LINKRELAX(1) and EF_AVR32_PIC(2) after R_AVR32_32
    // and R_AVR32_16, so its type map gives those for 1 and 2, which the switch doesn't handle.
    if (c.type_name.starts_with("EF_")) {
      mark_unhandled(b, c);
      return RelocationResult::unsupported();
    }
    switch (c.type) {
      case R_AVR32_32: set_int(i32(static_cast<std::int64_t>(i32(s)) + addend)); break;
      case R_AVR32_DIFF32: set_int(i32(static_cast<std::int64_t>(i32(s)) + addend + old)); break;
      case R_AVR32_22H_PCREL: {  // BR{cond4}
        const std::int32_t v = i32((s + addend - offset) >> 1);
        set_int(old | ((shl(v & 0x001e0000, 8) | shl(v & 0x00010000, 4) | (v & 0x0000ffff)) & 0x1e10ffff));
        break;
      }
      case R_AVR32_11H_PCREL: {  // RJMP
        const std::int32_t v = i32(((s + addend - offset) >> 1) << 4);
        set_int(old | shl(v & 0x00000ff3, 16) | shl((v & 0x00003000) >> 12, 16));
        break;
      }
      case R_AVR32_9H_PCREL:  // BR{cond3}
        set_int(old | shl(i32((((s + addend - offset) >> 1) << 4) & 0x00000ff0), 16));
        break;
      case R_AVR32_32_CPENT: {
        const std::int32_t v = i32(static_cast<std::int64_t>(i32(s)) + addend);
        set_int(v);
        constant_pool(b, c, v);
        (void)b.listing_create_data(c.at, "pointer");  // a failure Java prints and goes on from
        break;
      }
      case R_AVR32_CPCALL: {  // MCALL
        const std::int64_t from = (old & 0x000f0000) == 0xf0000 ? (offset & ~std::int64_t{3}) : offset;
        set_int(old | i32(((s + addend - from) >> 2) & 0x0000ffff));
        break;
      }
      case R_AVR32_9W_CP:  // LDDPC
        set_int(old | shl(i32((ushr(s + addend - (offset & ~std::int64_t{3}), 2) << 4) & 0x000007f0), 16));
        break;
      case R_AVR32_ALIGN: return RelocationResult::skipped();
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, 4};
  }

 private:
  /// A global object's or untyped symbol's entry that points outside memory gets a block there,
  /// "cpool.<name>", zeroed, of the symbol's size or 2.
  static void constant_pool(Builder& b, const Call& c, std::int32_t value) {
    const program::AddressSpace& space = b.default_space();
    // space.getAddress(int): a negative one is out of bounds, which Java doesn't catch.
    if (value < 0 || static_cast<std::uint64_t>(value) > space.max_offset()) throw IoError("Address offset out of bounds: 0x" + hex(static_cast<std::uint32_t>(value)));
    const auto at = b.parse(space.name + ":" + hex(static_cast<std::uint64_t>(value)));
    if (!at || b.block_at(*at)) return;
    const Symbol& sym = c.symbol;
    if (sym.bind() != STB_GLOBAL || (sym.type() != STT_OBJECT && sym.type() != STT_NOTYPE)) return;
    const std::int64_t size = sym.st_size == 0 ? 2 : sym.st_size;
    const bool object = sym.type() == STT_OBJECT;
    const int flags = detail::kRead | (object ? detail::kWrite : detail::kExecute);
    b.create_block_of("cpool." + sym.name.value_or(""), *at, std::vector<std::byte>(static_cast<std::size_t>(size), std::byte{0}),
                      object ? "Constant Pool Global Variable Object" : "Constant Pool Global External Function", "AVR32-ELF Loader", flags);
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_avr32_handler(const compat::Profile& profile) { return std::make_unique<Avr32Handler>(profile); }

}  // namespace geryon::loaders::elf
