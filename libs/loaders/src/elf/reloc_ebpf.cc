// eBPF_ElfRelocationHandler.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// eBPF_ElfRelocationType.
enum : int { R_BPF_64_64 = 1, R_BPF_64_32 = 10 };

constexpr std::int32_t i32(std::int64_t v) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(v))); }

class EbpfHandler final : public RelocationHandler {
 public:
  explicit EbpfHandler(const compat::Profile& profile) : RelocationHandler(profile, "eBPF_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_BPF; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    const RelocationTable* table = ctx.table();
    if (table != nullptr && table->relocated_section != nullptr && table->relocated_section->name.starts_with(".debug")) {
      return RelocationResult::skipped();
    }
    if (handle_unresolved_symbol(ctx, c.relocation, c.at)) return RelocationResult::failure();
    // Where Java would dereference a symbol address it hasn't: the null symbol's.
    const auto symbol_word = [&] {
      if (!c.symbol_address) throw IoError("NullPointerException in eBPF_ElfRelocationHandler");
      return static_cast<std::int64_t>(c.symbol_address->word_offset());
    };
    switch (c.type) {
      case R_BPF_64_64: {
        // lddw: the 64-bit immediate, and the source register marked as a map's.
        const std::int64_t value = symbol_word();
        const auto dst = static_cast<std::int8_t>(ctx.read(c.at.add(1), 1));
        ctx.write(c.at.add(4), static_cast<std::uint64_t>(value), 8);
        ctx.write(c.at.add(1), static_cast<std::uint8_t>(dst + 0x10), 1);
        return {RelocStatus::Applied, 12};
      }
      case R_BPF_64_32: {
        // A call's immediate: in instructions from the next one.
        const auto next = static_cast<std::int64_t>(c.at.add(8).word_offset());
        if (c.symbol.is_function()) {
          ctx.write(c.at.add(4), static_cast<std::uint32_t>(i32((symbol_word() - next) / 8)), 4);
        } else if (c.symbol.is_section() && static_cast<std::int32_t>(ctx.read(c.at, 4)) == 0x1085) {
          const SectionHeader* section = ctx.elf().section(c.symbol_name);
          if (section == nullptr) throw IoError("NullPointerException in eBPF_ElfRelocationHandler");
          const std::int64_t start = static_cast<std::int64_t>(ctx.builder().image_base_offset()) + ctx.elf().adjust_for_prelink(section->sh_addr);
          const auto imm = static_cast<std::int32_t>(ctx.read(c.at.add(4), 4));
          // The kernel's llvm_reloc rule: the target is (imm + 1) * 8 into its section.
          const std::int64_t target = start + i32((static_cast<std::int64_t>(imm) + 1) * 8);
          ctx.write(c.at.add(4), static_cast<std::uint32_t>(i32((target - next) / 8)), 4);
        }
        return {RelocStatus::Applied, 8};
      }
      default: return RelocationResult::unsupported();  // unmarked, as Java leaves them
    }
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_ebpf_handler(const compat::Profile& profile) { return std::make_unique<EbpfHandler>(profile); }

}  // namespace geryon::loaders::elf
