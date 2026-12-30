#include "sections.hh"

#include <zlib.h>

#include <array>
#include <cstdio>

namespace geryon::analysis::dwarf {

namespace {

constexpr std::array<std::string_view, 12> kNames = {"debug_info",      "debug_abbrev",  "debug_str",      "debug_line_str", "debug_line",        "debug_loc",
                                                     "debug_loclists", "debug_ranges",  "debug_rnglists", "debug_addr",     "debug_str_offsets", "debug_macro"};
constexpr std::uint32_t kZlibMagic = 0x5a4c4942;  // "ZLIB", big-endian

Result<std::vector<std::byte>> block_bytes(const program::Program& program, const program::MemoryBlock& b) {
  std::vector<std::byte> out(b.length);
  if (auto r = program.read_block(b, 0, out); !r) return std::unexpected(r.error());
  return out;
}

/// getInputStreamForCompressedSection: "ZLIB", the size, then a zlib stream.
Result<std::vector<std::byte>> inflate_zdebug(const std::vector<std::byte>& in) {
  const auto u8 = [&](std::size_t i) { return static_cast<std::uint32_t>(in[i]); };
  if (in.size() < 4) return fail(Errc::Io, "Unable to read past EOF");
  const std::uint32_t magic = (u8(0) << 24) | (u8(1) << 16) | (u8(2) << 8) | u8(3);
  if (magic != kZlibMagic) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%x", magic);
    return fail(Errc::Parse, std::string("Unknown compressed section format: ") + buf);
  }
  std::vector<std::byte> out;
  z_stream z{};
  if (inflateInit(&z) != Z_OK) return fail(Errc::Io, "inflateInit");
  z.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(in.data() + std::min<std::size_t>(12, in.size())));
  z.avail_in = static_cast<uInt>(in.size() - std::min<std::size_t>(12, in.size()));
  std::array<std::byte, 64 * 1024> chunk{};
  int status = Z_OK;
  while (status == Z_OK) {
    z.next_out = reinterpret_cast<Bytef*>(chunk.data());
    z.avail_out = static_cast<uInt>(chunk.size());
    status = inflate(&z, Z_NO_FLUSH);
    out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(chunk.size() - z.avail_out));
    if (status == Z_BUF_ERROR && z.avail_in == 0) break;  // the input ran out: what was inflated stands
  }
  inflateEnd(&z);
  if (status != Z_STREAM_END && status != Z_BUF_ERROR) return fail(Errc::Parse, "a zdebug section that doesn't inflate");
  return out;
}

}  // namespace

Sections SectionSet::sections() const {
  return {find("debug_info"), find("debug_abbrev"),  find("debug_str"),      find("debug_line_str"), find("debug_line"),        find("debug_loc"),
          find("debug_loclists"), find("debug_ranges"), find("debug_rnglists"), find("debug_addr"),     find("debug_str_offsets"), find("debug_macro")};
}

const formats::ByteProvider* SectionSet::find(std::string_view name) const {
  const auto it = found.find(name);
  return it != found.end() ? &it->second : nullptr;
}

const program::MemoryBlock* section_block(const program::Program& program, std::string_view name) {
  const auto named = [&](const std::string& n) -> const program::MemoryBlock* {
    for (const program::MemoryBlock& b : program.blocks()) {
      if (b.name == n) return &b;
    }
    return nullptr;
  };
  if (const auto* b = named(std::string(name))) return b;
  for (const char* prefix : {".", "_", "__"}) {
    if (const auto* b = named(prefix + std::string(name))) return b;
  }
  return nullptr;
}

bool has_dwarf_sections(const program::Program& program) {
  const bool plain = section_block(program, "debug_info") != nullptr && section_block(program, "debug_abbrev") != nullptr;
  return plain || (section_block(program, "zdebug_info") != nullptr && section_block(program, "zdebug_abbrev") != nullptr);
}

std::span<const std::string_view> section_names() { return kNames; }

Result<std::optional<SectionSet>> program_sections(const program::Program& program) {
  const bool plain = section_block(program, "debug_info") != nullptr && section_block(program, "debug_abbrev") != nullptr;
  const bool compressed = section_block(program, "zdebug_info") != nullptr && section_block(program, "zdebug_abbrev") != nullptr;
  if (!plain && !compressed) return std::optional<SectionSet>{};
  SectionSet out;
  for (const std::string_view name : kNames) {
    // getSectionAsByteProvider: the plain one if it's there and initialized, else (compressed) the "z" one inflated.
    if (const auto* b = section_block(program, name); b != nullptr && b->initialized()) {
      auto bytes = block_bytes(program, *b);
      if (!bytes) return std::unexpected(bytes.error());
      out.found.emplace(std::string(name), formats::ByteProvider::from_bytes(std::move(*bytes), std::string(name)));
      continue;
    }
    if (plain) continue;  // BaseSectionProvider alone: an uninitialized block is no bytes
    if (const auto* z = section_block(program, "z" + std::string(name)); z != nullptr && z->initialized()) {
      auto bytes = block_bytes(program, *z);
      if (!bytes) return std::unexpected(bytes.error());
      auto inflated = inflate_zdebug(*bytes);
      if (!inflated) return std::unexpected(inflated.error());
      out.found.emplace(std::string(name), formats::ByteProvider::from_bytes(std::move(*inflated), "uncompressed_" + std::string(name)));
    }
  }
  return std::optional<SectionSet>(std::move(out));
}

}  // namespace geryon::analysis::dwarf
