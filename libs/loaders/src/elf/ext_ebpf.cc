// eBPF_ElfExtension: GOT and PLT markup only for the 64-bit eBPF language.

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

class EbpfExtension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "eBPF_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_BPF && elf.is_64bit(); }
  [[nodiscard]] bool can_handle(Builder& b) const override {
    const auto& d = b.language().description();
    return can_handle(b.elf()) && d.processor == "eBPF" && d.size == 64;
  }
  void process_got_plt(Builder& b) const override {
    if (can_handle(b)) Extension::process_got_plt(b);
  }
};

}  // namespace

std::unique_ptr<Extension> make_ebpf_extension() { return std::make_unique<EbpfExtension>(); }

}  // namespace geryon::loaders::elf
