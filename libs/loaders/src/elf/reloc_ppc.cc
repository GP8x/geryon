// PowerPC_ElfRelocationHandler, with its context's small-data bases.

#include "../items.hh"
#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

using changeset::Value;

// PowerPC_ElfRelocationType.
enum : int {
  R_PPC_ADDR32 = 1, R_PPC_ADDR24 = 2, R_PPC_ADDR16 = 3, R_PPC_ADDR16_LO = 4, R_PPC_ADDR16_HI = 5, R_PPC_ADDR16_HA = 6, R_PPC_ADDR14 = 7,
  R_PPC_ADDR14_BRTAKEN = 8, R_PPC_ADDR14_BRNTAKEN = 9, R_PPC_REL24 = 10, R_PPC_REL14 = 11, R_PPC_REL14_BRTAKEN = 12, R_PPC_REL14_BRNTAKEN = 13,
  R_PPC_COPY = 19, R_PPC_GLOB_DAT = 20, R_PPC_JMP_SLOT = 21, R_PPC_RELATIVE = 22, R_PPC_UADDR32 = 24, R_PPC_UADDR16 = 25, R_PPC_REL32 = 26,
  R_PPC_EMB_SDA21 = 109,
};
constexpr int DT_PPC_GOT = 0x70000000;
constexpr std::int32_t kLow24 = 0x03FFFFFC, kLow14 = 0x0020FFFC;

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }
constexpr std::int32_t shl(std::int32_t v, int n) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << n); }

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class PpcContext final : public RelocationContext {
 public:
  using RelocationContext::RelocationContext;

  /// getSDABase and getSDA2Base: worked out once, then r13 or r2 over the executable blocks.
  std::optional<std::int32_t> sda_base(bool second) {
    std::optional<std::int32_t>& cached = second ? sda2_ : sda_;
    bool& tried = second ? tried2_ : tried_;
    if (tried) return cached;
    tried = true;
    const std::string name = second ? "_SDA2_BASE_" : "_SDA_BASE_";
    cached = base_offset(name, second ? std::vector<std::string>{".sdata2", ".sbss2"} : std::vector<std::string>{".sdata", ".sbss"});
    if (!cached) {
      b_.log("ERROR: failed to establish " + name);
      return std::nullopt;
    }
    for (const BlockInfo& block : b_.sink().blocks()) {
      if ((block.flags & detail::kExecute) == 0) continue;
      const auto start = b_.parse(block.start.space + ":" + hex(block.start.offset));
      if (!start) continue;
      b_.apply("register_value", {{"address", Value::text(start->text())},
                                  {"end", Value::text(start->add(static_cast<std::int64_t>(block.length) - 1).text())},
                                  {"register", Value::text(second ? "r2" : "r13")},
                                  {"value", Value::integer(*cached)}});
    }
    return cached;
  }

 private:
  /// getBaseOffset: the symbol's address, or the blocks' (their middle, aligned, if too far apart),
  /// labeled.
  std::optional<std::int32_t> base_offset(const std::string& symbol, const std::vector<std::string>& blocks) {
    const auto named = b_.sink().global_symbols_named(symbol);
    if (named.size() > 1) b_.log("Multiple " + symbol + " symbols found!");
    if (named.size() == 1) {
      const auto offset = static_cast<std::int32_t>(named.front().at.offset);
      b_.log("Using " + std::string(named.front().pinned ? "absolute " : "") + symbol + " of 0x" + hex(static_cast<std::uint32_t>(offset)));
      return offset;
    }
    std::optional<std::uint64_t> first, last;
    for (const std::string& name : blocks) {
      const auto block = b_.block_named(name);
      if (!block) continue;
      if (block->start.space != b_.default_space().name) {
        b_.log("ERROR: " + name + " not in default space");
        return std::nullopt;
      }
      const std::uint64_t end = block->start.offset + block->length - 1;
      first = first ? std::min(*first, block->start.offset) : block->start.offset;
      last = last ? std::max(*last, end) : end;
    }
    if (!first) return std::nullopt;
    std::uint64_t base = *first;
    const std::uint64_t range = *last - *first + 1;
    if (range > 0x7fff) base += (range / 2) & ~std::uint64_t{0x0f};
    const Addr at{b_.default_space().name, base, &b_.default_space()};
    b_.apply("create_label", {{"address", Value::text(at.text())}, {"name", Value::text(symbol)}}, changeset::Source::Analysis);
    const auto offset = static_cast<std::int32_t>(base);
    b_.log("Defined " + symbol + " of 0x" + hex(static_cast<std::uint32_t>(offset)));
    return offset;
  }

  std::optional<std::int32_t> sda_, sda2_;
  bool tried_ = false, tried2_ = false;
};

class PpcHandler final : public RelocationHandler {
 public:
  explicit PpcHandler(const compat::Profile& profile) : RelocationHandler(profile, "PowerPC_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_PPC && elf.is_32bit(); }
  [[nodiscard]] int relr_type() const override { return R_PPC_RELATIVE; }
  [[nodiscard]] std::unique_ptr<RelocationContext> context(Builder& b) const override { return std::make_unique<PpcContext>(this, b); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    auto& ctx = static_cast<PpcContext&>(c.context);
    Builder& b = ctx.builder();
    const int index = c.relocation.symbol_index();
    const std::int32_t addend = i32(c.relocation.r_addend);
    const std::int64_t relocbase = ctx.image_base_adjustment();
    const auto set_int = [&](const Addr& at, std::int32_t v) { ctx.write(at, static_cast<std::uint32_t>(v), 4); };
    const auto set_short = [&](std::int32_t v) { ctx.write(c.at, static_cast<std::uint16_t>(v), 2); };
    switch (c.type) {
      case R_PPC_RELATIVE:
        set_int(c.at, i32(static_cast<std::int64_t>(i32(relocbase)) + addend));
        return {RelocStatus::Applied, 4};
      case R_PPC_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    std::int64_t s = c.symbol_value;
    const std::int32_t offset = i32(static_cast<std::int64_t>(c.at.offset));
    std::int32_t old = static_cast<std::int32_t>(ctx.read(c.at, 4));  // read first, whatever the size
    std::int32_t value = 0;
    int length = 4;
    // A section symbol that a relocation reaches past the base from is the base.
    const auto section_base = [&]() {
      if (c.symbol.is_section() && c.symbol.st_value != 0 && static_cast<std::uint64_t>(s) > static_cast<std::uint64_t>(relocbase) &&
          static_cast<std::uint64_t>(s) <= static_cast<std::uint64_t>(relocbase + addend)) {
        s = i32(relocbase);
      }
    };
    switch (c.type) {
      case R_PPC_ADDR32:
      case R_PPC_UADDR32:
      case R_PPC_GLOB_DAT:
        set_int(c.at, i32(static_cast<std::int64_t>(i32(s)) + addend));
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_PPC_ADDR24:
        value = i32(static_cast<std::int64_t>(i32(s)) + addend) >> 2;
        set_int(c.at, (old & ~kLow24) | shl(value, 2));
        break;
      case R_PPC_ADDR16:
      case R_PPC_UADDR16:
        set_short(i32(static_cast<std::int64_t>(i32(s)) + addend));
        length = 2;
        break;
      case R_PPC_ADDR16_LO:
        section_base();
        set_short(i32(s + addend));
        length = 2;
        break;
      case R_PPC_ADDR16_HI:
        set_short(i32(static_cast<std::int64_t>(i32(s)) + addend) >> 16);
        length = 2;
        break;
      case R_PPC_ADDR16_HA:
        section_base();
        value = i32(s + addend);
        set_short((value >> 16) + ((value & 0x8000) != 0 ? 1 : 0));
        length = 2;
        break;
      case R_PPC_ADDR14:
      case R_PPC_ADDR14_BRTAKEN:
      case R_PPC_ADDR14_BRNTAKEN:
        value = i32(static_cast<std::int64_t>(i32(s)) + addend) >> 2;
        set_int(c.at, (old & ~kLow14) | (shl(value, 2) & kLow24));
        break;
      case R_PPC_REL24:
        value = i32(static_cast<std::int64_t>(i32(s)) + addend - offset) >> 2;
        set_int(c.at, (old & ~kLow24) | (shl(value, 2) & kLow24));
        break;
      case R_PPC_REL32: set_int(c.at, i32(static_cast<std::int64_t>(i32(s)) + addend - offset)); break;
      case R_PPC_REL14:
      case R_PPC_REL14_BRTAKEN:
      case R_PPC_REL14_BRNTAKEN:
        value = i32(static_cast<std::int64_t>(i32(s)) + addend - offset) >> 2;
        set_int(c.at, (old & ~kLow14) | (shl(value, 2) & kLow14));
        break;
      case R_PPC_JMP_SLOT: {
        const std::int32_t target = i32(static_cast<std::int64_t>(i32(s)) + addend);
        const DynamicTable* dynamic = ctx.elf().dynamic_table();
        if (dynamic != nullptr && dynamic->contains(DT_PPC_GOT)) {
          set_int(c.at, target);
          break;
        }
        const std::int32_t displacement = i32(static_cast<std::int64_t>(target) - offset);
        if ((shl(displacement, 6) >> 6) == displacement) {
          set_int(c.at, 0x48000000 | (displacement & 0x3fffffc));
        } else if ((target > 0 && target <= 0x1fffffc) || (target < 0 && target >= static_cast<std::int32_t>(0xfe000000))) {
          set_int(c.at, 0x48000002 | (target & 0x3fffffc));
        } else {
          mark_unhandled(b, c);
          return RelocationResult::failure();
        }
        break;
      }
      case R_PPC_EMB_SDA21: {
        const Addr aligned{c.at.space, c.at.offset & ~std::uint64_t{3}, c.at.base};
        old = static_cast<std::int32_t>(ctx.read(aligned, 4));
        const auto block = c.symbol_address ? b.block_at(*c.symbol_address) : std::nullopt;
        std::optional<std::int32_t> base;
        std::optional<int> gpr;
        if (block) {
          const std::string& name = block->name;
          if (name == ".sdata" || name == ".sbss") {
            base = ctx.sda_base(false);
            gpr = 13;
          } else if (name == ".sdata2" || name == ".sbss2") {
            base = ctx.sda_base(true);
            gpr = 2;
          } else if (name == ".PPC.EMB.sdata0" || name == ".PPC.EMB.sbss0") {
            base = 0;
            gpr = 0;
          } else if (name == "EXTERNAL") {
            mark_error(b, Call{c.context, c.relocation, c.type, c.type_name, aligned, c.symbol, c.symbol_address, c.symbol_value, c.symbol_name},
                       "Unsupported relocation for external symbol");
            return RelocationResult::failure();
          }
        }
        if (!gpr || !base) {
          mark_error(b, Call{c.context, c.relocation, c.type, c.type_name, aligned, c.symbol, c.symbol_address, c.symbol_value, c.symbol_name},
                     "Failed to identfy appropriate data block");
          return RelocationResult::failure();
        }
        value = i32(static_cast<std::int64_t>(i32(s)) - *base + addend) & 0xffff;
        value |= shl(*gpr, 16);
        value |= old & static_cast<std::int32_t>(0xffe00000);
        set_int(aligned, value);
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

std::unique_ptr<RelocationHandler> make_ppc_handler(const compat::Profile& profile) { return std::make_unique<PpcHandler>(profile); }

}  // namespace geryon::loaders::elf
