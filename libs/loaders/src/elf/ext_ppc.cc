// PowerPC_ElfExtension: VLE sections, the old ABI's GOT entry, and the GOT's blrl thunk.

#include <algorithm>

#include "../items.hh"
#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

using changeset::Value;

constexpr int DT_PPC_GOT = 0x70000000;
constexpr std::uint32_t kBlrl = 0x4e800021;
constexpr std::int64_t kShfPpcVle = 0x10000000;
constexpr std::int32_t kPfPpcVle = 0x10000000;
constexpr std::string_view kGotThunk = "get_pc_thunk_lr";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class PpcExtension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "PowerPC_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_PPC && elf.is_32bit(); }
  [[nodiscard]] bool can_handle(Builder& b) const override {
    const auto& d = b.language().description();
    return can_handle(b.elf()) && d.processor == "PowerPC" && d.size == 32;
  }

  void process_elf(Builder& b) const override {
    if (!can_handle(b)) return;
    process_vle_sections(b);
  }

  void process_got_plt(Builder& b) const override {
    process_dynamic_got_entry(b);
    Extension::process_got_plt(b);
    markup_got_blrl(b);
  }

 private:
  static std::optional<Addr> start_of(Builder& b, const BlockInfo& block) { return b.parse(block.start.space + ":" + hex(block.start.offset)); }

  /// processDynamicPpcGotEntry: DT_PPC_GOT says the old ABI, whose first GOT entry the link editor
  /// would have pointed at the dynamic table.
  static void process_dynamic_got_entry(Builder& b) {
    const DynamicTable* dynamic = b.elf().dynamic_table();
    if (dynamic == nullptr || !dynamic->contains(DT_PPC_GOT)) return;
    const Addr got = b.default_address(*dynamic->value(DT_PPC_GOT));
    const auto value = b.read_unsigned(got, 4);
    if (!value) {
      b.log("Unable to read bytes at " + got.shown(true));
      return;
    }
    const auto adjusted = static_cast<std::uint32_t>(static_cast<std::int32_t>(*value) + static_cast<std::int32_t>(b.image_base_adjustment()));
    b.add_artificial_relocation(got, 4);
    std::vector<std::uint8_t> bytes(4);
    for (int i = 0; i < 4; ++i) bytes[static_cast<std::size_t>(b.elf().big_endian() ? 3 - i : i)] = static_cast<std::uint8_t>(adjusted >> (8 * i));
    if (auto w = b.try_apply("write_bytes", {{"address", Value::text(got.text())}, {"hex", Value::bytes(std::move(bytes))}}); !w) b.log(w.error().message);
  }

  /// markupGotBLRL: an executable .got ending in blrl is a thunk that gives the PC.
  static void markup_got_blrl(Builder& b) {
    const auto& fixups = b.language().compiler_spec().call_fixups;
    const bool apply_fixup = std::ranges::find(fixups, kGotThunk) != fixups.end();
    std::vector<std::pair<Addr, BlockInfo>> blocks;
    for (const BlockInfo& block : b.sink().blocks()) {
      if (const auto start = start_of(b, block)) blocks.emplace_back(*start, block);
    }
    std::ranges::stable_sort(blocks, [](const auto& x, const auto& y) { return x.first < y.first; });
    for (const auto& [start, block] : blocks) {
      if (!block.name.starts_with(".got") || (block.flags & detail::kExecute) == 0) continue;
      const auto blrl = find_blrl(b, start, block);
      if (!blrl) continue;
      const Addr end = start.add(static_cast<std::int64_t>(block.length) - 1);
      b.apply("clear", {{"address", Value::text(blrl->text())}, {"end", Value::text(end.text())}});
      const Addr last = blrl->add(3);
      b.apply("disassemble", {{"address", Value::text(blrl->text())}, {"end", Value::text(last.text())}});
      const auto unit = b.sink().unit_containing(blrl->value());
      if (!unit || !unit->instruction || !(unit->start == blrl->value())) {
        b.log("Failed to generate blrl instruction within " + block.name);
        continue;
      }
      constexpr int kReturn = 4;  // FlowOverride.RETURN
      b.apply("flow_override", {{"address", Value::text(blrl->text())}, {"override", Value::integer(kReturn)}});
      if (!b.apply("function_create", {{"entry", Value::text(blrl->text())}, {"last", Value::text(last.text())}, {"name", Value::text(std::string(kGotThunk) + block.name)}})) {
        continue;
      }
      if (apply_fixup) b.apply("function_call_fixup", {{"entry", Value::text(blrl->text())}, {"name", Value::text(std::string(kGotThunk))}});
    }
  }

  /// findBLRL: back from the block's end, past zeros only, to the blrl.
  static std::optional<Addr> find_blrl(Builder& b, const Addr& start, const BlockInfo& block) {
    Addr at = start.add(static_cast<std::int64_t>(block.length) - 1);
    at.offset &= ~std::uint64_t{3};
    while (start < at) {
      if (const auto v = b.read_unsigned(at, 4)) {
        if (*v == kBlrl) return at;
        if (*v != 0) return std::nullopt;
      }
      const auto before = at.add_no_wrap(-4);
      if (!before) return std::nullopt;
      at = *before;
    }
    return std::nullopt;
  }

  /// processPpcVleSections: the vle context over VLE sections (or segments, without sections).
  static void process_vle_sections(Builder& b) {
    if (b.language().description().id.find(":VLE") == std::string::npos) return;
    const program::Register* vle = b.language().registers().find("vle");
    if (vle == nullptr || !vle->context) {
      b.log("ERROR: failed to locate 'vle' context register field");
      return;
    }
    const Header& elf = b.elf();
    const auto enable = [&](std::optional<Addr> at) {
      if (!at) {
        b.log("Failed to locate VLE load section/segment");
        return;
      }
      const auto block = b.block_at(*at);
      if (!block) return;
      b.log("Marked block " + block->name + " as VLE");
      const auto first = start_of(b, *block);
      if (!first) return;
      b.apply("register_value", {{"address", Value::text(first->text())},
                                 {"end", Value::text(first->add(static_cast<std::int64_t>(block->length) - 1).text())},
                                 {"register", Value::text("vle")},
                                 {"value", Value::integer(1)}});
    };
    if (elf.e_shnum != 0) {
      for (const SectionHeader* s : elf.sections(SHT_PROGBITS)) {
        if ((s->sh_flags & kShfPpcVle) != 0) enable(b.find_load_address(s, 0));
      }
    } else {
      for (const ProgramHeader* p : elf.program_headers(PT_LOAD)) {
        if ((p->p_flags & kPfPpcVle) != 0) enable(b.find_load_address(p, 0));
      }
    }
  }
};

}  // namespace

std::unique_ptr<Extension> make_ppc_extension() { return std::make_unique<PpcExtension>(); }

}  // namespace geryon::loaders::elf
