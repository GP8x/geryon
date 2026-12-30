// The Apple inputs left to Ghidra's own import: a whole dyld shared cache, a dylib a cache was
// extracted to (DyldCacheExtractor's footer at its end), and a kernelcache (a prelinked kernel or
// a Mach-O file set). Geryon would make a plain Mach-O of the last two, which isn't what
// Ghidra's DyldCacheExtractLoader and MachoPrelinkProgramBuilder make.

#include <string_view>

#include "dyld_cache.hh"
#include "geryon/formats/macho/macho_header.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders {

std::optional<std::string> left_to_ghidra(const ByteProvider& provider) {
  try {
    if (dyld::is_dyld_cache(provider)) return "a dyld shared cache";
    const std::span<const std::byte> bytes = provider.bytes();
    constexpr std::string_view kFooter = "Ghidra DYLD extraction v1";
    if (bytes.size() >= 4 && bytes.size() >= kFooter.size()) {
      const std::string_view tail(reinterpret_cast<const char*>(bytes.data() + bytes.size() - kFooter.size()), kFooter.size());
      std::uint32_t magic = 0;
      for (int i = 0; i < 4; ++i) magic |= std::uint32_t{static_cast<std::uint8_t>(bytes[static_cast<std::size_t>(i)])} << (8 * i);
      if (!formats::macho::is_magic(magic)) return std::nullopt;
      if (tail == kFooter) return "a dylib extracted from a dyld shared cache";
      const formats::macho::MachHeader h(provider, 0);
      // MachoPrelinkUtils: a __PRELINK segment or a file set entry.
      if (h.first(formats::macho::LoadCommand::Kind::FileSetEntry) != nullptr) return "a kernelcache (a Mach-O file set)";
      for (const formats::macho::LoadCommand* s : h.segments()) {
        if (s->segname.starts_with("__PRELINK")) return "a kernelcache (a prelinked kernel)";
      }
    }
  } catch (const formats::IoError&) {
  }
  return std::nullopt;
}

}  // namespace geryon::loaders
