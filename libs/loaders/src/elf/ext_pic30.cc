// PIC30_ElfExtension: data loads go to the data space at half their size, as the Microchip
// toolchain pads every data byte (and PSV data every pair of bytes).

#include "elf_builder.hh"
#include "elf_extensions.hh"

namespace geryon::loaders::elf {

namespace {

constexpr std::int16_t EM_DSPIC30F_ = 118;
constexpr std::int64_t SHF_PSV = 1 << 28;

class Pic30Extension final : public Extension {
 public:
  [[nodiscard]] std::string_view name() const override { return "PIC30_ElfExtension"; }
  [[nodiscard]] bool can_handle(const Header& elf) const override { return elf.e_machine == EM_DSPIC30F_; }
  /// The PIC-30/24 processors go by too many names to check the language's.
  [[nodiscard]] bool can_handle(Builder& b) const override { return can_handle(b.elf()); }

  [[nodiscard]] const program::AddressSpace* preferred_segment_space(Builder& b, const ProgramHeader& p) const override {
    return data_load(p) ? &b.default_data_space() : &b.default_space();
  }
  [[nodiscard]] const program::AddressSpace* preferred_section_space(Builder& b, const SectionHeader& s) const override {
    return data_load(s) ? &b.default_data_space() : &b.default_space();
  }
  [[nodiscard]] std::int64_t adjusted_load_size(const ProgramHeader& p) const override { return data_load(p) ? p.p_filesz / 2 : p.p_filesz; }
  [[nodiscard]] std::int64_t adjusted_memory_size(const ProgramHeader& p) const override { return data_load(p) ? p.p_memsz / 2 : p.p_memsz; }
  [[nodiscard]] std::int64_t adjusted_size(const SectionHeader& s) const override { return data_load(s) ? s.sh_size / 2 : s.sh_size; }
  /// For external symbols' allocation.
  [[nodiscard]] int default_alignment(Builder&) const override { return 4; }

  [[nodiscard]] bool filtered_load(Builder& b, const ProgramHeader* p, const SectionHeader* s, AddressValue start) const override {
    if (p == nullptr && s == nullptr) return false;
    return data_load(p, s) || in_data_space(b, start);
  }

  [[nodiscard]] std::vector<std::byte> filter_load(Builder& b, const ProgramHeader* p, const SectionHeader* s, AddressValue start, std::vector<std::byte> bytes,
                                                   std::int64_t length) const override {
    if (!data_load(p, s) && !in_data_space(b, start)) return Extension::filter_load(b, p, s, start, std::move(bytes), length);
    if (s == nullptr || (!b.elf().is_relocatable() && (s->sh_flags & SHF_PSV) != 0)) {
      // A PSV section is mapped into ROM where PT_LOAD went to physical memory; without such a
      // mapping it loads into RAM. Two bytes, then two of padding.
      return unpad(bytes, length, 2, false);
    }
    return unpad(bytes, length, 1, !debug(*s));
  }

 private:
  static bool debug(const SectionHeader& s) { return s.name.starts_with(".debug_") || s.name == ".comment"; }
  static bool data_load(const ProgramHeader& p) { return pic30_data_load(p); }
  static bool data_load(const SectionHeader& s) { return pic30_data_load(s); }
  static bool data_load(const ProgramHeader* p, const SectionHeader* s) { return s != nullptr ? data_load(*s) : data_load(*p); }
  static bool in_data_space(Builder& b, const AddressValue& start) {
    const auto at = b.parse(start.space + ":0");
    return at && at->base == &b.default_data_space();
  }

  /// PIC30FilteredDataInputStream (one data byte, one pad) and PIC30FilteredPSVDataInputStream
  /// (two of each), read for `length` bytes: a pad checked must be zero, as far as one is read.
  static std::vector<std::byte> unpad(const std::vector<std::byte>& raw, std::int64_t length, std::size_t run, bool check) {
    std::vector<std::byte> out;
    std::size_t pos = 0;
    while (static_cast<std::int64_t>(out.size()) < length && pos < raw.size()) {
      if (!out.empty() && out.size() % run == 0) {
        // The pad before the next data: what the stream reads first.
        for (std::size_t i = 0; i < run; ++i, ++pos) {
          if (pos >= raw.size()) {
            if (check) throw IoError("expected Data padding byte, pos=" + std::to_string(pos));
            return out;
          }
          if (check && raw[pos] != std::byte{0}) throw IoError("expected Data padding byte, pos=" + std::to_string(pos));
        }
        if (pos >= raw.size()) return out;
      }
      out.push_back(raw[pos++]);
    }
    return out;
  }
};

}  // namespace

std::unique_ptr<Extension> make_pic30_extension() { return std::make_unique<Pic30Extension>(); }

}  // namespace geryon::loaders::elf
