#pragma once

// DWARFSectionProviderFactory's first two providers: BaseSectionProvider (the program's own
// .debug_* blocks, by name with ".", "_" and "__" before it) and CompressedSectionProvider (a
// "z" one's "ZLIB" stream, inflated) when the plain ones aren't there.

#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "dies.hh"
#include "geryon/base/error.hh"
#include "geryon/formats/bytes.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis::dwarf {

/// The sections a provider found, owning what it read.
class SectionSet {
 public:
  /// The DIE container's sections.
  [[nodiscard]] Sections sections() const;
  [[nodiscard]] const formats::ByteProvider* find(std::string_view name) const;

  std::map<std::string, formats::ByteProvider, std::less<>> found;  ///< by DWARFSectionId's name ("debug_info")
};

/// The DWARF sections a provider is asked for, by DWARFSectionId's name.
[[nodiscard]] std::span<const std::string_view> section_names();
/// BaseSectionProvider.getSection: the first block named `name`, else with each prefix before it.
[[nodiscard]] const program::MemoryBlock* section_block(const program::Program& program, std::string_view name);
/// DWARFProgram.hasExpectedDWARFSections: debug_info and debug_abbrev, plainly or as "z" ones.
[[nodiscard]] bool has_dwarf_sections(const program::Program& program);
/// The program's own sections (BaseSectionProvider, else CompressedSectionProvider over it): none
/// where it doesn't have debug_info and debug_abbrev either way. An uninitialized block is no
/// section's bytes; a "z" one in a format it doesn't know an error.
[[nodiscard]] Result<std::optional<SectionSet>> program_sections(const program::Program& program);

}  // namespace geryon::analysis::dwarf
