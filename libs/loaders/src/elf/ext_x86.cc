// X86_32_ElfExtension.

#include "../items.hh"
#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

using changeset::Value;

class X86_32Extension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "X86_32_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_386 && elf.is_32bit(); }
  [[nodiscard]] bool can_handle(Builder& b) const override {
    const auto& d = b.language().description();
    return can_handle(b.elf()) && d.processor == "x86" && d.size == 32;
  }

  void process_got_plt(Builder& b) const override {
    if (!can_handle(b)) return;
    Extension::process_got_plt(b);
    process_plt_sections(b);
  }

 private:
  // processX86PltSections: the PLT GOT's address as EBX over each .plt section, for analysis to
  // resolve the thunks.
  static void process_plt_sections(Builder& b) {
    const Header& elf = b.elf();
    const DynamicTable* dynamic = elf.dynamic_table();
    if (dynamic == nullptr || !dynamic->contains(DT_PLTGOT)) return;
    const std::uint64_t pltgot = b.default_address(elf.adjust_for_prelink(*dynamic->value(DT_PLTGOT))).offset;
    for (const SectionHeader& s : elf.sections()) {
      if (!s.is_executable()) continue;
      if (s.name != ".plt" && !s.name.starts_with(".plt.")) continue;
      const auto block = b.block_named(s.name);
      if (!block) {
        b.log("Skipped processing of " + s.name + ": memory block not found");
        continue;
      }
      const auto start = b.parse(block->start.space + ":0");
      if (!start) continue;
      const Addr first{block->start.space, block->start.offset, start->base};
      b.apply("register_value", {{"address", Value::text(first.text())},
                                 {"end", Value::text(first.add(static_cast<std::int64_t>(block->length) - 1).text())},
                                 {"register", Value::text("EBX")},
                                 {"value", Value::integer(static_cast<std::int64_t>(pltgot))}});
    }
  }
};

}  // namespace

std::unique_ptr<Extension> make_x86_32_extension() { return std::make_unique<X86_32Extension>(); }

}  // namespace geryon::loaders::elf
