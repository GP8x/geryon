// X86_64_ElfRelocationHandler (with its GOT context) and X86_32_ElfRelocationHandler.

#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

// X86_64_ElfRelocationType.
enum : int {
  R_X86_64_64 = 1, R_X86_64_PC32 = 2, R_X86_64_GOT32 = 3, R_X86_64_PLT32 = 4, R_X86_64_COPY = 5, R_X86_64_GLOB_DAT = 6, R_X86_64_JUMP_SLOT = 7,
  R_X86_64_RELATIVE = 8, R_X86_64_GOTPCREL = 9, R_X86_64_32 = 10, R_X86_64_32S = 11, R_X86_64_16 = 12, R_X86_64_PC16 = 13, R_X86_64_8 = 14,
  R_X86_64_PC8 = 15, R_X86_64_DTPMOD64 = 16, R_X86_64_DTPOFF64 = 17, R_X86_64_TPOFF64 = 18, R_X86_64_GOTOFF64 = 25, R_X86_64_GOTPC32 = 26,
  R_X86_64_GOT64 = 27, R_X86_64_GOTPCREL64 = 28, R_X86_64_PLTOFF64 = 31, R_X86_64_SIZE32 = 32, R_X86_64_SIZE64 = 33, R_X86_64_TLSDESC = 36,
  R_X86_64_IRELATIVE = 37, R_X86_64_RELATIVE64 = 38, R_X86_64_GOTPCRELX = 41, R_X86_64_REX_GOTPCRELX = 42,
};

// X86_32_ElfRelocationType.
enum : int {
  R_386_32 = 1, R_386_PC32 = 2, R_386_GOT32 = 3, R_386_PLT32 = 4, R_386_COPY = 5, R_386_GLOB_DAT = 6, R_386_JMP_SLOT = 7, R_386_RELATIVE = 8,
  R_386_GOTOFF = 9, R_386_GOTPC = 10, R_386_TLS_TPOFF = 14, R_386_TLS_DTPMOD32 = 35, R_386_TLS_DTPOFF32 = 36, R_386_TLS_TPOFF32 = 37,
  R_386_IRELATIVE = 42,
};

class X86_64Context final : public GotRelocationContext {
 public:
  using GotRelocationContext::GotRelocationContext;

 protected:
  [[nodiscard]] bool requires_got_entry(const Relocation& r) const override {
    if (!handler_->type_name(r.type())) return false;
    switch (r.type()) {
      case R_X86_64_GOTPCREL:
      case R_X86_64_GOTPCREL64:
      case R_X86_64_GOTPCRELX:
      case R_X86_64_REX_GOTPCRELX: return true;  // may over-allocate %got, which some need
      default: return false;
    }
  }
};

class X86_64Handler final : public RelocationHandler {
 public:
  explicit X86_64Handler(const compat::Profile& profile) : RelocationHandler(profile, "X86_64_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_X86_64; }
  [[nodiscard]] int relr_type() const override { return R_X86_64_RELATIVE; }
  [[nodiscard]] std::unique_ptr<RelocationContext> context(Builder& b) const override { return std::make_unique<X86_64Context>(this, b); }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const Relocation& r = c.relocation;
    std::int64_t addend = r.has_addend ? r.r_addend : ctx.read_signed(c.at, 8);
    const auto offset = static_cast<std::int64_t>(c.at.offset);
    const int index = r.symbol_index();
    int length = 8;
    std::int64_t value = 0;
    switch (c.type) {
      case R_X86_64_RELATIVE:
      case R_X86_64_RELATIVE64: {
        const std::int64_t adjustment = ctx.image_base_adjustment();
        value = ctx.elf().is_prelinked() ? ctx.read_signed(c.at, 8) + adjustment : addend + adjustment;
        ctx.write(c.at, static_cast<std::uint64_t>(value), 8);
        return {RelocStatus::Applied, length};
      }
      case R_X86_64_IRELATIVE:
        value = addend + ctx.image_base_adjustment();
        ctx.write(c.at, static_cast<std::uint64_t>(value), 8);
        return {RelocStatus::Applied, length};
      case R_X86_64_DTPMOD64:
      case R_X86_64_DTPOFF64:
      case R_X86_64_TPOFF64:
      case R_X86_64_TLSDESC:
        mark_warning(b, c, "Thread Local Symbol relocation not supported");
        return RelocationResult::unsupported();
      case R_X86_64_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, r, c.at)) return RelocationResult::failure();
    auto& got = static_cast<X86_64Context&>(ctx);
    const auto got_failure = [&](const std::string& message) {
      mark_error(b, c, message);
      return RelocationResult::failure();
    };
    switch (c.type) {
      case R_X86_64_64:
        value = c.symbol_value + addend;
        ctx.write(c.at, static_cast<std::uint64_t>(value), 8);
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_X86_64_16:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend), 2);
        length = 2;
        break;
      case R_X86_64_8:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend), 1);
        length = 1;
        break;
      case R_X86_64_PC32:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend - offset), 4);
        length = 4;
        break;
      case R_X86_64_PC16:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend - offset), 2);
        length = 2;
        break;
      case R_X86_64_PC8:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend - offset), 1);
        length = 1;
        break;
      case R_X86_64_GOT32:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend), 4);
        length = 4;
        break;
      case R_X86_64_PLT32:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend - offset), 4);
        length = 4;
        break;
      case R_X86_64_GLOB_DAT:
      case R_X86_64_JUMP_SLOT:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend), 8);
        break;
      case R_X86_64_GOTOFF64: {
        std::int64_t dotgot = 0;
        try {
          dotgot = ctx.got_value();
        } catch (const NotFoundError&) {
          return got_failure("GOT allocation failure");
        }
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend - dotgot), 8);
        break;
      }
      case R_X86_64_32:
      case R_X86_64_32S:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value + addend), 4);
        length = 4;
        break;
      case R_X86_64_SIZE32:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol.st_size + addend), 4);
        length = 4;
        break;
      case R_X86_64_SIZE64:
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol.st_size + addend), 8);
        break;
      case R_X86_64_GOTPC32: {
        std::int64_t dotgot = 0;
        try {
          dotgot = ctx.got_value();
        } catch (const NotFoundError& e) {
          return got_failure(e.what());
        }
        ctx.write(c.at, static_cast<std::uint64_t>(dotgot + addend - offset), 4);
        length = 4;
        break;
      }
      case R_X86_64_GOTPCRELX:
      case R_X86_64_REX_GOTPCRELX: {
        // The relaxed forms, as a non-PIC link makes them: an indirect MOV, JMP or CALL made direct.
        const Addr op_at = c.at.add(-2), modrm_at = c.at.add(-1);
        std::optional<Addr> direct;
        const auto op = static_cast<std::uint8_t>(ctx.read(op_at, 1));
        const auto modrm = static_cast<std::uint8_t>(ctx.read(modrm_at, 1));
        const std::int8_t symbol_type = c.symbol.type();
        if (symbol_type < STT_NOTYPE || symbol_type > STT_COMMON) {
          // OS-specific symbol types stay as they are
        } else if (op == 0x8b) {  // MOV to LEA
          b.add_artificial_relocation(op_at, 2);
          ctx.write(op_at, 0x8d, 1);
          direct = c.at;
        } else if (op == 0xff) {
          if (modrm == 0x25) {  // indirect JMP to direct, a NOP after it
            b.add_artificial_relocation(op_at, 2);
            ctx.write(op_at, 0xe9, 1);
            ctx.write(c.at.add(3), 0x90, 1);
            direct = modrm_at;
            addend += 1;
          } else if (modrm == 0x15) {  // indirect CALL to addr32 CALL
            b.add_artificial_relocation(op_at, 2);
            ctx.write(op_at, 0x67, 1);
            ctx.write(modrm_at, 0xe8, 1);
            direct = c.at;
          }
        }
        if (direct) {
          ctx.write(*direct, static_cast<std::uint64_t>(c.symbol_value + addend - offset), 4);
          length = 4;
          break;
        }
        [[fallthrough]];  // as a plain GOTPCREL
      }
      case R_X86_64_GOTPCREL: {
        const auto entry = got.got_entry_address(c.symbol);
        if (!entry) return got_failure("GOT allocation failure");
        ctx.write(c.at, static_cast<std::uint64_t>(static_cast<std::int64_t>(entry->offset) + addend - offset), 4);
        length = 4;
        break;
      }
      case R_X86_64_GOTPCREL64: {
        const auto entry = got.got_entry_address(c.symbol);
        if (!entry) return got_failure("GOT allocation failure");
        ctx.write(c.at, static_cast<std::uint64_t>(static_cast<std::int64_t>(entry->offset) + addend - offset), 8);
        break;
      }
      case R_X86_64_GOT64: {
        const auto entry = got.got_entry_address(c.symbol);
        if (!entry) return got_failure("GOT allocation failure");
        ctx.write(c.at, static_cast<std::uint64_t>(static_cast<std::int64_t>(entry->offset) + addend), 8);
        break;
      }
      case R_X86_64_PLTOFF64: {
        std::int64_t dotgot = 0;
        try {
          dotgot = ctx.got_value();
        } catch (const NotFoundError&) {
          return got_failure("GOT allocation failure");
        }
        ctx.write(c.at, static_cast<std::uint64_t>(c.symbol_value - dotgot + addend), 8);
        break;
      }
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, length};
  }
};

class X86_32Handler final : public RelocationHandler {
 public:
  explicit X86_32Handler(const compat::Profile& profile) : RelocationHandler(profile, "X86_32_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_386; }
  [[nodiscard]] int relr_type() const override { return R_386_RELATIVE; }

 protected:
  RelocationResult relocate(const Call& c) const override {
    RelocationContext& ctx = c.context;
    Builder& b = ctx.builder();
    const Relocation& r = c.relocation;
    const std::int64_t addend = r.has_addend ? r.r_addend : ctx.read_signed(c.at, 4);
    const std::int64_t offset = static_cast<std::int32_t>(c.at.offset);
    const int index = r.symbol_index();
    const auto set = [&](std::int64_t v) { ctx.write(c.at, static_cast<std::uint32_t>(v), 4); };
    switch (c.type) {
      case R_386_RELATIVE: {
        const auto base = static_cast<std::int64_t>(b.image_base_offset());
        if (ctx.elf().is_prelinked()) {
          set(static_cast<std::int32_t>(ctx.read_signed(c.at, 4)) + static_cast<std::int32_t>(ctx.image_base_adjustment()));
        } else {
          set(static_cast<std::int32_t>(base + addend));
        }
        return {RelocStatus::Applied, 4};
      }
      case R_386_IRELATIVE:
        mark_error(b, c, "Indirect computed relocation not supported");
        return RelocationResult::unsupported();
      case R_386_GOTPC: {
        try {
          set(static_cast<std::int32_t>(ctx.got_value() + addend - offset));
        } catch (const NotFoundError& e) {
          mark_error(b, c, e.what());
          return RelocationResult::failure();
        }
        return {RelocStatus::Applied, 4};
      }
      case R_386_COPY:
        mark_unsupported_copy(b, c);
        return RelocationResult::unsupported();
      case R_386_TLS_DTPMOD32:
      case R_386_TLS_DTPOFF32:
      case R_386_TLS_TPOFF32:
      case R_386_TLS_TPOFF:
        mark_warning(b, c, "Thread Local Symbol relocation not supported");
        return RelocationResult::unsupported();
      default: break;
    }
    if (handle_unresolved_symbol(ctx, r, c.at)) return RelocationResult::failure();
    switch (c.type) {
      case R_386_32:
        set(static_cast<std::int32_t>(c.symbol_value + addend));
        if (index != 0 && addend != 0 && !c.symbol.is_section()) {
          warn_external_offset(b, c.at, c.symbol_address, c.symbol_name, addend);
          apply_component_offset_pointer(b, c.at, addend);
        }
        break;
      case R_386_PC32:
      case R_386_PLT32: set(static_cast<std::int32_t>(c.symbol_value + addend - offset)); break;
      case R_386_GOT32: set(static_cast<std::int32_t>(c.symbol_value + addend)); break;
      case R_386_GLOB_DAT:
      case R_386_JMP_SLOT: set(static_cast<std::int32_t>(c.symbol_value)); break;
      case R_386_GOTOFF: {
        try {
          const std::int64_t dotgot = ctx.got_value();
          set(static_cast<std::int32_t>(c.symbol_value) + static_cast<std::int32_t>(addend) - static_cast<std::int32_t>(dotgot));
        } catch (const NotFoundError& e) {
          mark_error(b, c, e.what());
          return RelocationResult::failure();
        }
        break;
      }
      default:
        mark_unhandled(b, c);
        return RelocationResult::unsupported();
    }
    return {RelocStatus::Applied, 4};
  }
};

}  // namespace

std::unique_ptr<RelocationHandler> make_x86_64_handler(const compat::Profile& profile) { return std::make_unique<X86_64Handler>(profile); }
std::unique_ptr<RelocationHandler> make_x86_32_handler(const compat::Profile& profile) { return std::make_unique<X86_32Handler>(profile); }

std::unique_ptr<RelocationHandler> make_relocation_handler(const compat::Profile& profile, std::string_view java_class) {
  if (java_class == "X86_64_ElfRelocationHandler") return make_x86_64_handler(profile);
  if (java_class == "X86_32_ElfRelocationHandler") return make_x86_32_handler(profile);
  if (java_class == "AARCH64_ElfRelocationHandler") return make_aarch64_handler(profile);
  if (java_class == "ARM_ElfRelocationHandler") return make_arm_handler(profile);
  if (java_class == "RISCV_ElfRelocationHandler") return make_riscv_handler(profile);
  if (java_class == "PowerPC_ElfRelocationHandler") return make_ppc_handler(profile);
  if (java_class == "PowerPC64_ElfRelocationHandler") return make_ppc64_handler(profile);
  if (java_class == "MIPS_ElfRelocationHandler") return make_mips_handler(profile);
  if (java_class == "SH_ElfRelocationHandler") return make_sh_handler(profile);
  if (java_class == "SPARC_ElfRelocationHandler") return make_sparc_handler(profile);
  if (java_class == "SPARC64_ElfRelocationHandler") return make_sparc64_handler(profile);
  if (java_class == "Loongarch_ElfRelocationHandler") return make_loongarch_handler(profile);
  if (java_class == "Hexagon_ElfRelocationHandler") return make_hexagon_handler(profile);
  if (java_class == "MSP430_ElfRelocationHandler") return make_msp430_handler(profile);
  if (java_class == "MSP430X_ElfRelocationHandler") return make_msp430x_handler(profile);
  if (java_class == "AVR8_ElfRelocationHandler") return make_avr8_handler(profile);
  if (java_class == "Xtensa_ElfRelocationHandler") return make_xtensa_handler(profile);
  if (java_class == "eBPF_ElfRelocationHandler") return make_ebpf_handler(profile);
  if (java_class == "NDS32_ElfRelocationHandler") return make_nds32_handler(profile);
  if (java_class == "AVR32_ElfRelocationHandler") return make_avr32_handler(profile);
  if (java_class == "PIC30_ElfRelocationHandler") return make_pic30_handler(profile);
  if (java_class == "Tricore_ElfRelocationHandler") return make_tricore_handler(profile);
  return nullptr;
}

}  // namespace geryon::loaders::elf
