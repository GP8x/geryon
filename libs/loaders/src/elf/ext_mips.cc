// MIPS_ElfExtension: ISA modes, the GOT's entries and their external linkage, options and
// register info, and MIPS64's relocation format.

#include "../items.hh"
#include "../types.hh"
#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

using changeset::Value;
using detail::EnumType;
using detail::StructType;

constexpr int DT_MIPS_LOCAL_GOTNO = 0x7000000a, DT_MIPS_GOTSYM = 0x70000013, DT_MIPS_OPTIONS = 0x70000029, DT_MIPS_GP_VALUE = 0x70000030,
              DT_MIPS_PLTGOT = 0x70000032;
constexpr int PT_MIPS_REGINFO = 0x70000000, PT_MIPS_OPTIONS = 0x70000002;
constexpr int SHT_MIPS_REGINFO = 0x70000006, SHT_MIPS_OPTIONS = 0x7000000d;
constexpr int STO_MIPS_PLT = 0x08, STO_MIPS_MICROMIPS = 0x80, STO_MIPS_MIPS16 = 0xf0;
constexpr std::int16_t SHN_MIPS_ACOMMON = static_cast<std::int16_t>(0xff00), SHN_MIPS_TEXT = static_cast<std::int16_t>(0xff01),
                       SHN_MIPS_DATA = static_cast<std::int16_t>(0xff02);
constexpr std::int16_t ET_MIPS_PSP_PRX = static_cast<std::int16_t>(0xffa0);
constexpr int ODK_REGINFO = 1;
constexpr std::string_view kGp0 = "_mips_gp0_value", kGp = "_mips_gp_value";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class MipsExtension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "MIPS_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_MIPS; }
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()) && b.language().description().processor == "MIPS"; }

  [[nodiscard]] bool mips64_relocations(const Header& h) const override { return h.is_64bit(); }
  void finish_relocation(const Header& h, Relocation& r) const override { mips64_finish_relocation(h, r); }

  [[nodiscard]] std::optional<std::string> relocation_type(Builder& b, const RelocationTable& table, const detail::StructType& standard) const override {
    if (!b.elf().is_64bit()) return b.define(standard.fields());
    StructType t(std::string("/ELF/Elf64_MIPS_Rel") + (table.addend ? "a" : ""));
    t.add("qword", "r_offset", "location to apply the relocation action");
    t.add("dword", "r_sym").add("byte", "r_ssym").add("byte", "r_rtype3").add("byte", "r_rtype2").add("byte", "r_rtype1");
    if (table.addend) t.add("qword", "r_addend", "a constant addend used to compute the relocatable field value");
    return b.define(t.fields());
  }

  [[nodiscard]] std::optional<AddressValue> creating_function(Builder& b, AddressValue address) const override {
    if (b.language().registers().find("ISA_MODE") == nullptr) return address;
    if ((address.offset & 1) != 0) {
      address.offset -= 1;
      set_isa(b, address);
    }
    return address;
  }

  [[nodiscard]] std::optional<AddressValue> calculate_symbol_address(Builder& b, const Symbol& s, bool& no_value) const override {
    no_value = false;
    if (!s.processor_specific_section_index()) return std::nullopt;
    if (s.st_shndx == SHN_MIPS_ACOMMON || s.st_shndx == SHN_MIPS_TEXT || s.st_shndx == SHN_MIPS_DATA) {
      return AddressValue{b.default_space().name, static_cast<std::uint64_t>(s.st_value + b.image_base_adjustment())};
    }
    return std::nullopt;
  }

  [[nodiscard]] std::optional<std::int64_t> section_symbol_relative_offset(const SectionHeader& section, AddressValue base, const Symbol& s) const override {
    if (section.header->e_type == ET_MIPS_PSP_PRX) return s.st_value;
    return Extension::section_symbol_relative_offset(section, base, s);
  }

  [[nodiscard]] std::optional<AddressValue> evaluate_symbol(Builder& b, const Symbol& s, std::optional<AddressValue> address, bool external) const override {
    if (address) update_non_relocatable_got_entries(b, s, *address);
    if (external || !address || s.name.value_or("").find_first_not_of(" \t\n\v\f\r") == std::string::npos) return address;
    if (s.is_function(false)) {
      if (b.language().registers().find("ISA_MODE") != nullptr) {
        // applyIsaMode: an odd address, or a MIPS16 or microMIPS symbol, is in the other ISA.
        const int mode = static_cast<std::uint8_t>(s.st_other) & 0xf0;
        bool enable = false;
        if ((address->offset & 1) != 0) {
          enable = true;
          address->offset -= 1;
        } else {
          enable = mode == STO_MIPS_MIPS16 || mode == STO_MIPS_MICROMIPS;
        }
        if (enable) set_isa(b, *address);
      }
      if ((static_cast<std::uint8_t>(s.st_other) & STO_MIPS_PLT) != 0) {
        if (const auto at = b.parse(address->space + ":" + hex(address->offset))) b.create_external_function_linkage(*s.name, *at, std::nullopt);
      }
    }
    return address;
  }

  void process_elf(Builder& b) const override {
    process_headers(b);
    // processMipsDyanmics: DT_MIPS_GP_VALUE.
    const DynamicTable* dynamic = b.elf().dynamic_table();
    if (dynamic != nullptr && dynamic->contains(DT_MIPS_GP_VALUE)) {
      const std::int64_t gp = b.elf().adjust_for_prelink(*dynamic->value(DT_MIPS_GP_VALUE));
      b.create_symbol(b.default_address(gp), std::string(kGp), false, false);
      b.log(std::string(kGp) + "=0x" + hex(static_cast<std::uint64_t>(gp)));
    }
  }

  void process_got_plt(Builder& b) const override {
    fixup_got(b);
    fixup_mips_got(b);
    Extension::process_got_plt(b);
    // processMipsStubsSection.
    if (const auto stubs = b.block_named(".MIPS.stubs"); stubs && (stubs->flags & detail::kExecute) != 0) {
      if (const auto start = b.parse(stubs->start.space + ":" + hex(stubs->start.offset))) {
        b.process_linkage_table(".MIPS.stubs", *start, start->add(static_cast<std::int64_t>(stubs->length) - 1));
      }
    }
  }

 private:
  static void set_isa(Builder& b, const AddressValue& at) {
    const std::string text = at.space + ":" + hex(at.offset);
    b.apply("register_value", {{"address", Value::text(text)}, {"end", Value::text(text)}, {"register", Value::text("ISA_MODE")}, {"value", Value::integer(1)}});
  }

  static int pointer_size(Builder& b) { return b.elf().is_64bit() ? 8 : 4; }

  static void write(Builder& b, const Addr& at, std::uint64_t value, int size) {
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    for (int i = 0; i < size; ++i) bytes[static_cast<std::size_t>(b.elf().big_endian() ? size - 1 - i : i)] = static_cast<std::uint8_t>(value >> (8 * i));
    if (auto w = b.try_apply("write_bytes", {{"address", Value::text(at.text())}, {"hex", Value::bytes(std::move(bytes))}}); !w) throw IoError(w.error().message);
  }

  /// adjustTableEntryIfNonZero: an entry moved with the image base, and where it is.
  static Addr adjust_entry_if_non_zero(Builder& b, const Addr& base, int index, std::int64_t adjustment) {
    const int size = pointer_size(b);
    const Addr at = base.add(static_cast<std::int64_t>(index) * size);
    if (adjustment != 0) {
      const auto v = b.read_unsigned(at, size);
      if (!v) throw IoError("Unable to read bytes at " + at.shown(true));
      if (size == 8) {
        const auto offset = static_cast<std::int64_t>(*v);
        const std::int64_t moved = offset + adjustment;
        if (offset != 0 && offset != moved) {
          b.add_artificial_relocation(at, 8);
          write(b, at, static_cast<std::uint64_t>(moved), 8);
        }
      } else {
        const auto offset = static_cast<std::int32_t>(*v);
        const auto moved = static_cast<std::int32_t>(static_cast<std::int64_t>(offset) + adjustment);
        if (offset != 0 && offset != moved) {
          b.add_artificial_relocation(at, 4);
          write(b, at, static_cast<std::uint32_t>(moved), 4);
        }
      }
    }
    return at;
  }

  static void set_entry_if_zero(Builder& b, const Addr& base, int index, std::int64_t value) {
    const int size = pointer_size(b);
    const Addr at = base.add(static_cast<std::int64_t>(index) * size);
    const auto v = b.read_unsigned(at, size);
    if (!v) throw IoError("Unable to read bytes at " + at.shown(true));
    const std::int64_t offset = size == 8 ? static_cast<std::int64_t>(*v) : static_cast<std::int32_t>(*v);
    if (offset == 0 && value != 0) {
      b.add_artificial_relocation(at, size);
      write(b, at, static_cast<std::uint64_t>(value), size);
    }
  }

  /// updateNonRelocatebleGotEntries: an external's GOT entry, if the file left it zero.
  static void update_non_relocatable_got_entries(Builder& b, const Symbol& s, const AddressValue& address) {
    const Header& elf = b.elf();
    if (elf.is_relocatable() || s.table == nullptr || !s.table->is_dynamic) return;
    const auto got = b.got_value();
    if (!got) return;
    const DynamicTable* dynamic = elf.dynamic_table();
    if (dynamic == nullptr || !dynamic->contains(DT_MIPS_LOCAL_GOTNO) || !dynamic->contains(DT_MIPS_GOTSYM)) return;
    const auto locals = static_cast<std::int32_t>(*dynamic->value(DT_MIPS_LOCAL_GOTNO));
    const auto first = static_cast<std::int32_t>(*dynamic->value(DT_MIPS_GOTSYM));
    if (s.index < first) return;  // not external
    const Addr base{b.default_space().name, static_cast<std::uint64_t>(*got), &b.default_space()};
    try {
      set_entry_if_zero(b, base, locals + (s.index - first), static_cast<std::int64_t>(address.offset) - b.image_base_adjustment());
    } catch (const IoError&) {
      // only in Ghidra's own log
    }
  }

  /// ElfDefaultGotPltMarkup.isValidPointer.
  static bool valid_pointer(Builder& b, const Addr& at) {
    const auto v = b.read_unsigned(at, pointer_size(b));
    if (!v) return false;
    const Addr to = b.truncated(b.default_space(), *v);
    if (b.block_at(to)) return true;
    const auto primary = b.sink().primary_symbol(to.value());
    return primary && primary->source != "DEFAULT";
  }

  static void set_constant(Builder& b, const Addr& at) {
    const auto block = b.block_at(at);
    if (!block || (block->flags & detail::kWrite) == 0 || block->name.starts_with(".got")) return;
    b.apply("data_setting", {{"address", Value::text(at.text())}, {"name", Value::text("mutability")}, {"value", Value::integer(2)}});
  }

  /// fixupGot: the local entries moved and made pointers, the globals' too, externals linked.
  static void fixup_got(Builder& b) {
    const Header& elf = b.elf();
    const DynamicTable* dynamic = elf.dynamic_table();
    const SymbolTable* symbols = elf.dynamic_symbol_table();
    if (dynamic == nullptr || symbols == nullptr) return;
    if (!dynamic->contains(DT_MIPS_LOCAL_GOTNO) || !dynamic->contains(DT_MIPS_GOTSYM)) return;
    const auto got = b.got_value();
    if (!got) return;
    const Addr base{b.default_space().name, static_cast<std::uint64_t>(*got), &b.default_space()};
    try {
      const auto locals = static_cast<std::int32_t>(*dynamic->value(DT_MIPS_LOCAL_GOTNO));
      const auto first = static_cast<std::int32_t>(*dynamic->value(DT_MIPS_GOTSYM));
      const std::int64_t shift = b.image_base_adjustment();
      for (int i = 0; i < locals; ++i) {
        const Addr entry = adjust_entry_if_non_zero(b, base, i, shift);
        if (b.create_data(entry, "pointer") && valid_pointer(b, entry)) set_constant(b, entry);
      }
      int index = locals;
      for (std::size_t i = static_cast<std::size_t>(std::max(first, 0)); i < symbols->symbols.size(); ++i) {
        const Addr entry = adjust_entry_if_non_zero(b, base, index++, shift);
        if (!b.create_data(entry, "pointer")) continue;
        set_constant(b, entry);
        const Symbol& s = symbols->symbols[i];
        if (s.is_function(false) && s.st_shndx == 0) {
          const std::string name = s.name.value_or("");
          if (name.find_first_not_of(" \t\n\v\f\r") == std::string::npos) continue;
          const auto to = b.read_unsigned(entry, pointer_size(b));
          if (to) b.create_external_function_linkage(name, b.truncated(b.default_space(), *to), entry);
        }
      }
    } catch (const IoError& e) {
      b.log("Failed to adjust GOT: " + std::string(e.what()));
    }
  }

  /// fixupMipsGot: the MIPS PLT GOT's entries for the global functions below DT_MIPS_GOTSYM.
  static void fixup_mips_got(Builder& b) {
    const Header& elf = b.elf();
    const DynamicTable* dynamic = elf.dynamic_table();
    const SymbolTable* symbols = elf.dynamic_symbol_table();
    if (dynamic == nullptr || symbols == nullptr) return;
    if (!dynamic->contains(DT_MIPS_PLTGOT) || !dynamic->contains(DT_MIPS_GOTSYM)) return;
    const auto named = b.sink().global_symbols_named("__DT_MIPS_PLTGOT");
    if (named.size() > 1) b.log("Multiple __DT_MIPS_PLTGOT symbols found!");
    if (named.size() != 1) return;
    const auto base = b.parse(named.front().at.space + ":" + hex(named.front().at.offset));
    if (!base) return;
    try {
      const auto first = static_cast<std::int32_t>(*dynamic->value(DT_MIPS_GOTSYM));
      const std::int64_t shift = b.image_base_adjustment();
      int index = 1;
      for (int i = 0; i < first && static_cast<std::size_t>(i) < symbols->symbols.size(); ++i) {
        const Symbol& s = symbols->symbols[static_cast<std::size_t>(i)];
        if (!s.is_function(false) || !s.is_global() || s.st_shndx != 0) continue;
        const Addr entry = adjust_entry_if_non_zero(b, *base, ++index, shift);
        if (b.create_data(entry, "pointer")) set_constant(b, entry);
      }
    } catch (const IoError& e) {
      b.log("Failed to adjust MIPS GOT: " + std::string(e.what()));
    }
  }

  // --- options and register info ---

  static void process_headers(Builder& b) {
    const Header& elf = b.elf();
    std::optional<Addr> options, reginfo;
    for (const ProgramHeader& p : elf.program_headers()) {
      if (p.p_type == PT_MIPS_OPTIONS) options = b.find_load_address(&p, 0);
      if (p.p_type == PT_MIPS_REGINFO) reginfo = b.find_load_address(&p, 0);
    }
    for (const SectionHeader& s : elf.sections()) {
      if (s.sh_type == SHT_MIPS_OPTIONS) options = b.find_load_address(&s, 0);
      if (s.sh_type == SHT_MIPS_REGINFO) reginfo = b.find_load_address(&s, 0);
    }
    if (!options) {
      const DynamicTable* dynamic = elf.dynamic_table();
      if (dynamic != nullptr && dynamic->contains(DT_MIPS_OPTIONS)) options = b.default_address(elf.adjust_for_prelink(*dynamic->value(DT_MIPS_OPTIONS)));
    }
    if (options) process_options(b, *options);
    if (reginfo) process_reginfo(b, *reginfo);
  }

  static void process_options(Builder& b, const Addr& at) {
    const std::string prefix = b.elf().is_64bit() ? "Elf64" : "Elf32";
    EnumType kinds("/" + prefix + "_MipsOptionKind", 1);
    int value = 0;
    for (const char* k : {"ODK_NULL", "ODK_REGINFO", "ODK_EXCEPTIONS", "ODK_PAD", "ODK_HWPATCH", "ODK_FILL", "ODK_TAGS", "ODK_HWAND", "ODK_HWOR",
                          "ODK_GP_GROUP", "ODK_IDENT", "ODK_PAGESIZE"}) {
      kinds.add(k, value++);
    }
    const auto kind_type = b.define(kinds.fields());
    if (!kind_type) return;
    StructType header("/ELF/" + prefix + "_MipsOptionHeader");
    header.add(*kind_type, "kind").add("byte", "size").add("word", "section").add("dword", "info");
    const auto header_type = b.define(header.fields());
    if (!header_type) return;
    constexpr int kHeaderLength = 8;
    std::int64_t limit = 0;
    if (const auto block = b.block_at(at)) limit = static_cast<std::int64_t>(block->start.offset + block->length - 1 - at.offset) + 1;
    Addr next = at;
    int data_size = 0;
    try {
      while (limit >= kHeaderLength) {
        next = next.add(data_size);
        const auto kind = b.read_unsigned(next, 1);
        if (!kind) break;
        if (*kind == 0) break;
        if (!b.create_data(next, *header_type)) break;
        const auto size_byte = b.read_unsigned(next.add(1), 1);
        if (!size_byte) break;
        const int size = static_cast<int>(*size_byte & 0xff) - kHeaderLength;
        data_size = size + (size % 8);
        next = next.add(kHeaderLength);
        if (*kind == ODK_REGINFO) {
          process_reginfo(b, next);
        } else if (data_size > 0) {
          b.create_data(next, "byte[" + std::to_string(data_size) + "]");
        }
        limit -= kHeaderLength + data_size;
      }
    } catch (const IoError&) {
    }
  }

  static void process_reginfo(Builder& b, const Addr& at) {
    const auto existing = b.sink().global_symbols_named(std::string(kGp0));
    const bool multiple = existing.size() > 1;
    std::optional<std::uint64_t> other;
    if (existing.size() == 1) other = existing.front().at.offset;
    const bool wide = b.elf().is_64bit();
    const std::string prefix = wide ? "Elf64" : "Elf32";
    EnumType mask("/" + prefix + "_GPRMask_MIPS", 4);
    static constexpr const char* kRegs[] = {"gpr_zero", "gpr_at", "gpr_v0", "gpr_v1", "gpr_a0", "gpr_a1", "gpr_a2", "gpr_a3", "gpr_t0", "gpr_t1", "gpr_t2",
                                            "gpr_t3", "gpr_t4", "gpr_t5", "gpr_t6", "gpr_t7", "gpr_s0", "gpr_s1", "gpr_s2", "gpr_s3", "gpr_s4", "gpr_s5",
                                            "gpr_s6", "gpr_s7", "gpr_t8", "gpr_t9", "gpr_k0", "gpr_k1", "gpr_gp", "gpr_sp", "gpr_fp", "gpr_ra"};
    for (int i = 0; i < 32; ++i) mask.add(kRegs[i], std::int64_t{1} << i);
    const auto mask_type = b.define(mask.fields());
    if (!mask_type) return;
    StructType info("/ELF/" + prefix + "_RegInfo_MIPS");
    info.add(*mask_type, "ri_gprmask");
    if (wide) info.add("dword", "ri_pad");
    info.add("dword[4]", "");
    info.add(wide ? "qword" : "dword", "ri_gp_value");
    const auto type = b.define(info.fields());
    if (!type || !b.create_data(at, *type)) return;
    // ri_gp_value is gp0.
    const auto gp0 = b.read_unsigned(at.add(wide ? 24 : 20), wide ? 8 : 4);
    if (!gp0) return;
    if (multiple || other) {
      if (multiple || *gp0 != *other) b.log("Multiple gp0 values defined (not supported): 0x" + hex(*gp0));
      return;
    }
    const Addr gp{b.default_space().name, *gp0, &b.default_space()};
    b.create_symbol(gp, std::string(kGp0), false, true);
    b.log(std::string(kGp0) + "=0x" + hex(*gp0));
  }
};

}  // namespace

std::unique_ptr<Extension> make_mips_extension() { return std::make_unique<MipsExtension>(); }

}  // namespace geryon::loaders::elf
