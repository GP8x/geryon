// ElfLoadAdapter and the processors' ElfExtensions: what a processor changes about loading ELF.
// What it changes about reading the header is libs/formats', whose names (the header
// reader's) are this namespace's too.

#pragma once

#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#include "../types.hh"
#include "geryon/formats/elf/elf_extension.hh"
#include "geryon/formats/elf/elf_header.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders::elf {

using namespace formats::elf;  // NOLINT(google-build-using-namespace): the header's reader, as before it moved

class Builder;

/// ElfLoadAdapter: the defaults, which each processor's extension overrides in part; the header's
/// part is formats::elf::Extension's.
class Extension : public formats::elf::Extension {
 public:
  /// canHandle(ElfLoadHelper): the header, and the program's language too.
  [[nodiscard]] virtual bool can_handle(Builder&) const { return false; }
  using formats::elf::Extension::can_handle;

  /// May parse the header further, as Java's do to look at its sections.
  virtual void add_load_options(Header&, std::vector<Option>&) const {}
  /// getAdjustedMemoryOffset.
  [[nodiscard]] virtual std::int64_t adjusted_memory_offset(std::int64_t offset, const program::AddressSpace&) const { return offset; }

  // What happens as the program is built; the defaults are ElfLoadAdapter's.
  [[nodiscard]] virtual const program::AddressSpace* preferred_segment_space(Builder& b, const ProgramHeader& p) const;
  [[nodiscard]] virtual std::optional<AddressValue> preferred_segment_address(Builder& b, const ProgramHeader& p) const;
  [[nodiscard]] virtual int default_alignment(Builder& b) const;
  [[nodiscard]] virtual const program::AddressSpace* preferred_section_space(Builder& b, const SectionHeader& s) const;
  [[nodiscard]] virtual std::optional<AddressValue> preferred_section_address(Builder& b, const SectionHeader& s) const;
  virtual void process_elf(Builder&) const {}
  virtual void process_got_plt(Builder& b) const;
  /// ElfRelocation.toDataType: the relocation entry's type (MIPS 64 splits r_info), as a path.
  [[nodiscard]] virtual std::optional<std::string> relocation_type(Builder& b, const RelocationTable& table, const detail::StructType& standard) const;
  /// creatingFunction: where a function at `address` really starts.
  [[nodiscard]] virtual std::optional<AddressValue> creating_function(Builder&, AddressValue address) const { return address; }
  /// calculateSymbolAddress: an address of the extension's choosing, or nothing for the default.
  [[nodiscard]] virtual std::optional<AddressValue> calculate_symbol_address(Builder&, const Symbol&, bool& no_value) const {
    no_value = false;
    return std::nullopt;
  }
  /// evaluateElfSymbol.
  [[nodiscard]] virtual std::optional<AddressValue> evaluate_symbol(Builder&, const Symbol&, std::optional<AddressValue> address, bool) const {
    return address;
  }
  /// getSectionSymbolRelativeOffset.
  [[nodiscard]] virtual std::optional<std::int64_t> section_symbol_relative_offset(const SectionHeader& s, AddressValue, const Symbol& symbol) const {
    if (s.header->is_relocatable()) return symbol.st_value;
    return std::nullopt;
  }
  /// hasFilteredLoadInputStream / getFilteredLoadInputStream: bytes that load differently from
  /// how the file holds them. The filter gets the loadable's raw bytes (from its start, whatever
  /// part of it the block is) and gives up to `length` of what loads; IoError where Java's stream
  /// throws.
  [[nodiscard]] virtual bool filtered_load(Builder&, const ProgramHeader*, const SectionHeader*, AddressValue) const { return false; }
  [[nodiscard]] virtual std::vector<std::byte> filter_load(Builder&, const ProgramHeader*, const SectionHeader*, AddressValue, std::vector<std::byte> bytes,
                                                           std::int64_t length) const {
    if (static_cast<std::int64_t>(bytes.size()) > length) bytes.resize(static_cast<std::size_t>(length));
    return bytes;
  }
};

/// ElfExtensionFactory.getLoadAdapter: the first extension, in the profile's order, that takes
/// the file; nothing for the plain adapter.
[[nodiscard]] std::unique_ptr<Extension> find_extension(const Header& header);

}  // namespace geryon::loaders::elf
