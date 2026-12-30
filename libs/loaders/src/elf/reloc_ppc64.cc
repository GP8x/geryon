// PowerPC64_ElfRelocationHandler.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// PowerPC64_ElfRelocationType.
enum : int {
  R_PPC64_ADDR32 = 1, R_PPC64_ADDR24 = 2, R_PPC64_ADDR16 = 3, R_PPC64_ADDR16_LO = 4, R_PPC64_ADDR16_HI = 5, R_PPC64_ADDR16_HA = 6,
  R_PPC64_ADDR14 = 7, R_PPC64_ADDR14_BRTAKEN = 8, R_PPC64_ADDR14_BRNTAKEN = 9, R_PPC64_REL24 = 10, R_PPC64_REL14 = 11,
  R_PPC64_REL14_BRTAKEN = 12, R_PPC64_REL14_BRNTAKEN = 13, R_PPC64_COPY = 19, R_PPC64_GLOB_DAT = 20, R_PPC64_JMP_SLOT = 21,
  R_PPC64_RELATIVE = 22, R_PPC64_UADDR32 = 24, R_PPC64_UADDR16 = 25, R_PPC64_REL32 = 26, R_PPC64_ADDR64 = 38, R_PPC64_UADDR64 = 43,
  R_PPC64_TOC16_LO = 48, R_PPC64_TOC16_HI = 49, R_PPC64_TOC16_HA = 50, R_PPC64_TOC = 51, R_PPC64_TOC16_LO_DS = 64,
};
constexpr std::int32_t kLow24 = 0x03FFFFFC, kLow14 = 0x0020FFFC;

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }

class Ppc64Handler final : public RelocationHandler {
 public:
  explicit Ppc64Handler(const compat::Profile& profile) : RelocationHandler(profile, "PowerPC64_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_PPC64; }
  [[nodiscard]] int relr_type() const override { return R_PPC64_RELATIVE; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const std::int64_t addend = c.relocation.r_addend;
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    const int index = c.relocation.symbol_index();
    std::int64_t toc = 0;
    switch (c.type) {
      case R_PPC64_TOC16_LO:
      case R_PPC64_TOC16_HI:
      case R_PPC64_TOC16_HA:
      case R_PPC64_TOC16_LO_DS:
      case R_PPC64_TOC: {
        const auto named = b.sink().global_symbols_named("TOC_BASE");
        if (named.size() > 1) b.log("Multiple TOC_BASE symbols found!");
        if (named.size() != 1) {
          mark_error(b, c, "TOC_BASE unknown");
          return RelocationResult::failure();
        }
        toc = static_cast<std::int64_t>(named.front().at.offset);
        break;
      }
      default: break;
    }
    switch (c.type) {
      case R_PPC64_RELATIVE:
        ctx.write(c.at, static_cast<std::uint64_t>(ctx.image_base_adjustment() + addend), 8);
        return {RelocStatus::Applied, 8};
      case R_PPC64_TOC:
        ctx.write(c.at, static_cast<std::uint64_t>(toc), 8);
        return {RelocStatus::Applied, 8};
      case R_PPC64_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    const std::int64_t s = c.symbol_value;
    const auto old = static_cast<std::int32_t>(ctx.read(c.at, 4));
    std::int32_t value = 0;
    int length = 4;
    const auto set_int = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    const auto set_short = [&](std::int32_t v) {
      ctx.write(c.at, static_cast<std::uint16_t>(v), 2);
      length = 2;
    };
    switch (c.type) {
      case R_PPC64_ADDR32:
      case R_PPC64_UADDR32: set_int(i32(s + addend)); break;
      case R_PPC64_ADDR24:
        value = i32((s + addend) >> 2);
        set_int((old & ~kLow24) | shl(value, 2));
        break;
      case R_PPC64_ADDR16:
      case R_PPC64_ADDR16_LO:
      case R_PPC64_UADDR16: set_short(i32(s + addend)); break;
      case R_PPC64_TOC16_LO: set_short(i32(s + addend - toc)); break;
      case R_PPC64_TOC16_LO_DS:
        value = i32((s + addend - toc) >> 2);
        set_short(static_cast<std::int32_t>((static_cast<std::uint32_t>(old) >> 16) & 0x3) | shl(value, 2));
        break;
      case R_PPC64_ADDR16_HI: set_short((i32(s + addend) >> 16) & 0xFFFF); break;
      case R_PPC64_TOC16_HI: set_short((i32(s + addend - toc) >> 16) & 0xFFFF); break;
      case R_PPC64_ADDR16_HA:
        value = i32(s + addend);
        set_short((value >> 16) + ((value & 0x8000) != 0 ? 1 : 0));
        break;
      case R_PPC64_TOC16_HA:
        value = i32(s + addend - toc);
        set_short((value >> 16) + ((value & 0x8000) != 0 ? 1 : 0));
        break;
      case R_PPC64_ADDR14:
      case R_PPC64_ADDR14_BRTAKEN:
      case R_PPC64_ADDR14_BRNTAKEN:
        value = i32((s + addend) >> 2);
        set_int((old & ~kLow14) | (shl(value, 2) & kLow24));
        break;
      case R_PPC64_REL24:
        value = i32((s + addend - offset) >> 2);
        set_int((old & ~kLow24) | (shl(value, 2) & kLow24));
        break;
      case R_PPC64_REL32: set_int(i32(s + addend - offset)); break;
      case R_PPC64_REL14:
      case R_PPC64_REL14_BRTAKEN:
      case R_PPC64_REL14_BRNTAKEN:
        value = i32(s + addend - offset) >> 2;
        set_int((old & ~kLow14) | (shl(value, 2) & kLow14));
        break;
      case R_PPC64_JMP_SLOT: {
        const auto block = c.symbol_address ? b.block_at(*c.symbol_address) : std::nullopt;
        if (!block) throw MemoryAccessError("Relocation symbol not found in memory: " + (c.symbol_address ? c.symbol_address->shown() : std::string("null")));
        if (block->name == "EXTERNAL") {
          ctx.write(c.at, static_cast<std::uint64_t>(s), 8);
          length = 8;
          break;
        }
        if (ppc64_abi_version(ctx.elf()) == 1) {
          // The function descriptor itself, copied.
          const auto bytes = b.sink().read(c.symbol_address->value(), 24);
          if (!bytes) throw MemoryAccessError("Unable to read bytes at " + c.symbol_address->shown(true));
          changeset::Value::Bytes copy;
          for (const std::byte x : *bytes) copy.push_back(static_cast<std::uint8_t>(x));
          if (auto w = b.try_apply("write_bytes", {{"address", changeset::Value::text(c.at.text())}, {"hex", changeset::Value::bytes(std::move(copy))}}); !w) {
            throw MemoryAccessError(w.error().message);
          }
          length = 24;
        } else {
          ctx.write(c.at, static_cast<std::uint64_t>(s), 8);
          length = 8;
        }
        break;
      }
      case R_PPC64_UADDR64:
      case R_PPC64_ADDR64:
      case R_PPC64_GLOB_DAT:
        ctx.write(c.at, static_cast<std::uint64_t>(s + addend), 8);
        length = 8;
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }
};

}  // namespace

int ppc64_abi_version(const Header& elf) {
  // getPpc64ElfABIVersion: an .opd section means version 1, else e_flags says.
  if (elf.e_machine != EM_PPC64) return 0;
  if (elf.section(".opd") != nullptr) return 1;
  return elf.e_flags & 3;
}

std::unique_ptr<RelocationHandler> make_ppc64_handler(const compat::Profile& profile) { return std::make_unique<Ppc64Handler>(profile); }

}  // namespace geryon::loaders::elf
