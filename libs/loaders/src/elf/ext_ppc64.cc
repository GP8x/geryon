// PowerPC64_ElfExtension: TOC_BASE, ELFv1 function descriptors (.opd), ELFv2 local entries and
// r12, and the PLT's pointer table.

#include <algorithm>

#include "../items.hh"
#include "elf_builder.hh"
#include "elf_extensions.hh"
#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

using changeset::Value;

constexpr int kPltHeadSize = 16;
constexpr std::string_view kFnDescriptorType = "_ELFv1_PPC64_FN_DESCR_TYPE_";
constexpr std::string_view kTocBase = "TOC_BASE";
constexpr std::string_view kOpd = ".opd";
constexpr int kRelative = 22;  // R_PPC64_RELATIVE
constexpr int kGlobalEntryOffset[] = {0, 0, 1, 2, 4, 8, 16, 0};

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class Ppc64Extension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "PowerPC64_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_PPC64; }
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()) && b.language().description().processor == "PowerPC"; }

  void process_elf(Builder& b) const override {
    if (!can_handle(b)) return;
    find_toc_base(b);  // the TOC_BASE symbol relocations use
  }

  void process_got_plt(Builder& b) const override {
    if (!can_handle(b)) return;
    set_entry_point_context(b);
    if (ppc64_abi_version(b.elf()) != 2) process_opd_section(b);  // remembers the descriptor size
    Extension::process_got_plt(b);
    if (ppc64_abi_version(b.elf()) == 2) {
      const auto toc = toc_symbol(b);
      if (toc) paint_toc(b, toc->offset);
    }
    if (!process_dynamic_plt_pointer_table(b)) process_plt_section_pointer_table(b);
  }

  [[nodiscard]] std::optional<AddressValue> evaluate_symbol(Builder& b, const Symbol& s, std::optional<AddressValue> address, bool external) const override {
    const Header& elf = b.elf();
    if (external || !address || !s.is_function(false) || ppc64_abi_version(elf) != 2) return address;
    if (!can_handle(b) || elf.e_machine != EM_PPC64 || b.language().description().size != 64) return address;
    const std::string name = s.name.value_or("");
    const auto at = b.parse(address->space + ":" + hex(address->offset));
    if (!at) return address;
    // ELFv2: st_other's local entry offset gives the local function the global one thunks.
    const int local_offset = kGlobalEntryOffset[(static_cast<std::uint8_t>(s.st_other) & 0xe0) >> 5] * 4;
    std::optional<Addr> local;
    if (local_offset != 0) {
      const std::string local_name = name.find_first_not_of(" \t\n\v\f\r") == std::string::npos ? std::string() : "." + name;
      try {
        const Addr local_at = at->add(local_offset);
        if (b.create_one_byte_function(local_name, local_at, false)) local = local_at;
        b.set_comment(local_at, "PRE", "local function entry for global function " + name + " at {@address " + at->shown() + "}");
      } catch (const IoError&) {
        b.log("Failed to generate local function symbol " + local_name + " at " + at->shown() + "+" + std::to_string(local_offset));
      }
    }
    const bool global = b.create_one_byte_function(name, *at, false);
    if (global && local) {
      b.apply("function_thunk", {{"entry", Value::text(at->text())}, {"to", Value::text(local->text())}});
      b.set_symbol_address(s, *at);
      return std::nullopt;  // the symbol's made
    }
    return address;
  }

 private:
  static std::optional<Addr> start_of(Builder& b, const BlockInfo& block) { return b.parse(block.start.space + ":" + hex(block.start.offset)); }

  static std::optional<Addr> toc_symbol(Builder& b) {
    const auto named = b.sink().global_symbols_named(std::string(kTocBase));
    if (named.size() > 1) b.log("PowerPC64_ELF> Multiple TOC_BASE symbols found!");
    if (named.size() != 1) return std::nullopt;
    return b.parse(named.front().at.space + ":" + hex(named.front().at.offset));
  }

  /// findTocBase: .toc's start, or 0x8000 into .got.
  static void find_toc_base(Builder& b) {
    std::optional<Addr> toc;
    if (const auto block = b.block_named(".toc")) {
      toc = start_of(b, *block);
    } else if (const auto got = b.block_named(".got")) {
      if (const auto start = start_of(b, *got)) toc = start->add_no_wrap(0x8000);
    }
    if (toc) b.create_symbol(*toc, std::string(kTocBase), false, false);
  }

  /// paintTocAsR2value: r2 over every executable block.
  static void paint_toc(Builder& b, std::uint64_t toc) {
    for (const BlockInfo& block : b.sink().blocks()) {
      if ((block.flags & detail::kExecute) == 0) continue;
      const auto start = start_of(b, block);
      if (!start) continue;
      b.apply("register_value", {{"address", Value::text(start->text())},
                                 {"end", Value::text(start->add(static_cast<std::int64_t>(block.length) - 1).text())},
                                 {"register", Value::text("r2")},
                                 {"value", Value::integer(static_cast<std::int64_t>(toc))}});
    }
  }

  /// setEntryPointContext: ELFv2 global functions are entered with r12 their own address.
  static void set_entry_point_context(Builder& b) {
    if (ppc64_abi_version(b.elf()) != 2) return;
    const auto r12 = [&](const AddressValue& at) {
      const std::string text = at.space + ":" + hex(at.offset);
      b.apply("register_value", {{"address", Value::text(text)}, {"end", Value::text(text)}, {"register", Value::text("r12")},
                                 {"value", Value::integer(static_cast<std::int64_t>(at.offset))}});
    };
    for (const AddressValue& at : b.sink().entry_points()) {
      if (b.sink().function_at(at)) r12(at);
    }
    const auto entry = b.sink().global_symbols_named("entry");
    if (entry.size() > 1) b.log("PowerPC64_ELF> Multiple entry symbols found!");
    if (entry.size() == 1 && entry.front().symbol.function) r12(entry.front().at);
  }

  static std::optional<std::uint64_t> pointer_at(Builder& b, const Addr& at, bool narrow) { return b.read_unsigned(at, narrow ? 4 : 8); }

  /// hasELFv1ThreePointerFnDescriptor: whether descriptors carry an environment pointer too,
  /// by whether the TOC pointer repeats at two or three pointers' spacing.
  static bool three_pointer_descriptors(Builder& b, const Addr& opd, bool narrow, bool first) {
    const int size = narrow ? 4 : 8;
    const auto toc_at = opd.add_no_wrap(size);
    if (!toc_at) throw IoError("Address Overflow");
    const auto toc = pointer_at(b, *toc_at, narrow);
    if (!toc) throw IoError("Unable to read bytes at " + toc_at->shown(true));
    if (const auto next_at = opd.add_no_wrap(3 * size)) {
      if (const auto next = pointer_at(b, *next_at, narrow); next && *next == *toc) return false;
    }
    if (!first) {
      if (const auto before_at = opd.add_no_wrap(-size)) {
        if (const auto before = pointer_at(b, *before_at, narrow); before && *before == *toc) return false;
      }
    }
    return true;
  }

  /// markupDescriptorEntry: the descriptor's pointers, and the function it describes with r2 its
  /// TOC; the function's symbol, if it has one.
  static std::optional<std::pair<Addr, ProgramSink::SymbolInfo>> markup_descriptor(Builder& b, const Addr& entry, bool global, bool three) {
    const int size = b.elf().is_64bit() ? 8 : 4;  // the default pointer size
    const bool ref_made = b.create_data(entry, "pointer");
    const Addr toc_at = entry.add(size);
    const bool toc_made = b.create_data(toc_at, "pointer");
    if (!ref_made || !toc_made) return std::nullopt;
    if (three) b.create_data(entry.add(2 * size), "pointer");
    const auto ref = pointer_at(b, entry, size == 4);
    if (!ref || *ref == 0) return std::nullopt;
    const Addr ref_at = b.truncated(b.default_space(), *ref);
    if (!b.block_at(ref_at)) return std::nullopt;
    const auto toc = pointer_at(b, toc_at, size == 4);
    if (!toc || *toc == 0) return std::nullopt;
    set_constant(b, entry);
    set_constant(b, toc_at);
    if (!b.sink().function_at(ref_at.value())) {
      if (b.relocation_type(ref_at) == kRelative) {
        const auto primary = b.sink().primary_symbol(ref_at.value());
        if (!primary) return std::nullopt;
        return std::pair{ref_at, *primary};
      }
      if (!b.create_one_byte_function(std::nullopt, ref_at, global)) return std::nullopt;
    }
    b.apply("register_value", {{"address", Value::text(ref_at.text())}, {"end", Value::text(ref_at.text())}, {"register", Value::text("r2")},
                               {"value", Value::integer(static_cast<std::int64_t>(*toc))}});
    const auto primary = b.sink().primary_symbol(ref_at.value());
    if (!primary) return std::nullopt;
    return std::pair{ref_at, *primary};
  }

  /// ElfDefaultGotPltMarkup.setConstant.
  static void set_constant(Builder& b, const Addr& at) {
    const auto block = b.block_at(at);
    if (!block || (block->flags & detail::kWrite) == 0 || block->name.starts_with(".got")) return;
    b.apply("data_setting", {{"address", Value::text(at.text())}, {"name", Value::text("mutability")}, {"value", Value::integer(2)}});
  }

  static void rename_default_function(Builder& b, const Addr& at, const ProgramSink::SymbolInfo& s, const std::string& prefix) {
    if (!s.function || s.source != "DEFAULT") return;
    b.apply("rename", {{"address", Value::text(at.text())}, {"name", Value::text(s.name)}, {"new_name", Value::text(prefix + s.name)}});
  }

  /// processOPDSection: each ELFv1 descriptor's function, the descriptor's symbols moved to it.
  static void process_opd_section(Builder& b) {
    bool make_symbol = false;
    auto opd = b.block_named(std::string(kOpd));
    const Header& elf = b.elf();
    if (!opd) {
      if (elf.e_shnum == 0 || !(elf.is_executable() || elf.is_shared_object())) return;
      if (elf.entry() == 0) return;
      const Addr entry = b.truncated(b.default_space(), static_cast<std::uint64_t>(elf.entry() + b.image_base_adjustment()));
      opd = b.block_at(entry);
      make_symbol = true;
    }
    if (!opd || !opd->initialized || (opd->flags & detail::kExecute) != 0) return;
    const auto start = start_of(b, *opd);
    if (!start) return;
    if (make_symbol) b.create_symbol(*start, std::string(kOpd), false, false);
    const Addr end = start->add(static_cast<std::int64_t>(opd->length) - 1);
    try {
      const int size = b.elf().is_64bit() ? 8 : 4;
      const bool three = three_pointer_descriptors(b, *start, size == 4, true);
      const int entry_size = (three ? 3 : 2) * size;
      b.define_equate(std::string(kFnDescriptorType), three ? 0 : 1);
      for (Addr at = *start; at < end;) {
        process_opd_entry(b, at, three);
        const auto next = at.add_no_wrap(entry_size);
        if (!next) break;
        at = *next;
      }
    } catch (const IoError&) {
    }
    b.apply("block_flags", {{"address", Value::text(start->text())}, {"flags", Value::integer(opd->flags & ~detail::kWrite)}});
  }

  static void process_opd_entry(Builder& b, const Addr& opd, bool three) {
    const auto entries = b.sink().entry_points();
    const bool global = std::ranges::find(entries, opd.value()) != entries.end();
    const auto ref = markup_descriptor(b, opd, global, three);
    if (!ref) return;
    const auto& [ref_at, symbol] = *ref;
    if (!b.sink().function_at(opd.value())) {
      rename_default_function(b, ref_at, symbol, std::string(kOpd) + ".");
      return;  // done before
    }
    // A function at the descriptor itself: it goes, and its symbols move to the function.
    b.apply("function_remove", {{"entry", Value::text(opd.text())}});
    for (const ProgramSink::SymbolInfo& s : b.sink().symbols_at(opd.value())) {
      if (s.source == "DEFAULT") continue;  // dynamic
      b.apply("delete", {{"address", Value::text(opd.text())}, {"name", Value::text(s.name)}});
      b.create_symbol(ref_at, s.name, false, false);
    }
  }

  /// getPltSectionBlockSetReadOnly: a .plt section that holds pointers, made read-only.
  static std::optional<BlockInfo> plt_pointer_block(Builder& b) {
    const SectionHeader* plt = b.elf().section(".plt");
    if (plt == nullptr) return std::nullopt;
    auto block = b.block_named(plt->name);
    if (!block || plt->is_executable()) return std::nullopt;
    if (const auto start = start_of(b, *block)) {
      b.apply("block_flags", {{"address", Value::text(start->text())}, {"flags", Value::integer(block->flags & ~detail::kWrite)}});
    }
    return block;
  }

  static void process_plt_section_pointer_table(Builder& b) {
    const auto block = plt_pointer_block(b);
    if (!block) return;
    const auto start = start_of(b, *block);
    if (!start) return;
    if (ppc64_abi_version(b.elf()) == 2) {
      markup_v2_plt_got(b, *start, -1);
    } else {
      markup_v1_plt_pointer_table(b, *start, -1);
    }
  }

  static bool process_dynamic_plt_pointer_table(Builder& b) {
    const Header& elf = b.elf();
    const DynamicTable* dynamic = elf.dynamic_table();
    if (dynamic == nullptr || !dynamic->contains(DT_PLTGOT) || !dynamic->contains(DT_PLTRELSZ) || !dynamic->contains(DT_PLTREL)) return false;
    const Addr plt = b.default_address(elf.adjust_for_prelink(*dynamic->value(DT_PLTGOT)));
    const auto block = b.block_at(plt);
    if (!block || (block->flags & detail::kExecute) != 0) return false;
    const int entry_size = *dynamic->value(DT_PLTREL) == DT_RELA ? 24 : 16;
    const std::int64_t count = *dynamic->value(DT_PLTRELSZ) / entry_size;
    if (ppc64_abi_version(elf) == 2) {
      markup_v2_plt_got(b, plt, count);
    } else {
      markup_v1_plt_pointer_table(b, plt, count);
    }
    return true;
  }

  static void markup_v2_plt_got(Builder& b, const Addr& plt, std::int64_t count) {
    const int size = b.elf().is_64bit() ? 8 : 4;
    if (count <= 0) {
      const auto block = b.block_at(plt);
      if (!block) return;
      count = (static_cast<std::int64_t>(block->length) - kPltHeadSize) / size;
    }
    Addr at = plt.add(kPltHeadSize);
    for (std::int64_t i = 0; i < count; ++i) {
      if (!b.create_data(at, "pointer")) break;  // stops at the first that fails
      const auto next = at.add_no_wrap(size);
      if (!next) break;
      at = *next;
    }
  }

  static void markup_v1_plt_pointer_table(Builder& b, Addr plt, std::int64_t count) {
    const auto remembered = b.equate(std::string(kFnDescriptorType));
    if (!remembered) return;
    const bool three = *remembered == 0;
    const int size = b.elf().is_64bit() ? 8 : 4;
    const int entry_size = (three ? 3 : 2) * size;
    if (count <= 0) {
      const auto block = b.block_at(plt);
      if (!block) return;
      count = static_cast<std::int64_t>(block->length) / entry_size;
    }
    for (std::int64_t i = 0; i < count; ++i) {
      const auto next = plt.add_no_wrap(entry_size);
      if (!next) {
        b.log("Failed to process PltGot entries: Address Overflow");
        return;
      }
      plt = *next;
      const auto ref = markup_descriptor(b, plt, false, three);
      if (ref && ref->second.function && ref->second.source == "DEFAULT" && !b.is_external_block_address(ref->first)) {
        b.apply("rename", {{"address", Value::text(ref->first.text())}, {"name", Value::text(ref->second.name)}, {"new_name", Value::text(".plt." + ref->second.name)}});
      }
    }
  }
};

}  // namespace

std::unique_ptr<Extension> make_ppc64_extension() { return std::make_unique<Ppc64Extension>(); }

}  // namespace geryon::loaders::elf
