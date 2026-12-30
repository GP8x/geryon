#include "dyld_cache.hh"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <map>
#include <unordered_set>

namespace geryon::loaders::dyld {

namespace {

// DyldArchitecture.ARCHITECTURES, in order.
constexpr std::array<Architecture, 12> kArchitectures = {{
    {"X86", "dyld_v1    i386", "i386", 0x7, -1, false, false},
    {"X86_64", "dyld_v1  x86_64", "x86_64", 0x01000007, -1, false, true},
    {"X86_64h", "dyld_v1 x86_64h", "x86_64", 0x01000007, -1, false, true},
    {"POWERPC", "dyld_v1     ppc", "rosetta", 0x12, -1, true, false},
    {"ARMV6", "dyld_v1   armv6", "armv6", 0xc, 6, false, false},
    {"ARMV7", "dyld_v1   armv7", "arm7", 0xc, 9, false, false},
    {"ARMV7F", "dyld_v1  armv7f", "arm7", 0xc, 10, false, false},
    {"ARMV7S", "dyld_v1  armv7s", "arm7", 0xc, 11, false, false},
    {"ARMV7K", "dyld_v1  armv7k", "arm7", 0xc, 12, false, false},
    {"ARMV8A", "dyld_v1   arm64", "AARCH64", 0x0100000c, -1, false, true},
    {"ARMV8Ae", "dyld_v1  arm64e", "AARCH64", 0x0100000c, -1, false, true},
    {"ARM64_32", "dyld_v1arm64_32", "ARM64_32", 0x0200000c, -1, false, false},
}};
constexpr std::int32_t kCpuTypeArm64 = 0x0100000c, kCpuTypeX86_64 = 0x01000007;

/// DyldCacheMappingInfo or, with `with_slide`, DyldCacheMappingAndSlideInfo.
MappingInfo read_mapping(BinaryReader& r, bool with_slide) {
  MappingInfo m;
  m.address = r.next_s64();
  m.size = r.next_s64();
  m.file_offset = r.next_s64();
  if (with_slide) {
    m.slide_info_file_offset = r.next_s64();
    m.slide_info_file_size = r.next_s64();
    m.flags = r.next_s64();
  }
  m.max_prot = r.next_s32();
  m.init_prot = r.next_s32();
  return m;
}

/// readNextShortArray, as unsigned shorts; a negative count is IOException's.
std::vector<std::uint16_t> read_shorts(BinaryReader& r, std::int32_t count) {
  if (count < 0) throw IoError("Invalid number of elements specified: " + std::to_string(count));
  // Short of shorts, the reads fail at the file's end: fail before allocating them all.
  if (count > 0) (void)r.u8(r.index() + 2 * static_cast<std::uint64_t>(count) - 1);
  std::vector<std::uint16_t> out(static_cast<std::size_t>(count));
  for (std::uint16_t& v : out) v = r.next_u16();
  return out;
}

/// DyldCacheSlideInfoCommon.parseSlideInfo: the version's slide info at `offset`, or none with the
/// failure logged.
std::optional<SlideInfo> parse_slide_info(const BinaryReader& header, std::int64_t offset, const MappingInfo& mapping, MessageLog& log) {
  if (offset == 0) return std::nullopt;
  std::string error = "Failed to parse dyld_cache_slide_info";
  try {
    BinaryReader r = header.clone(static_cast<std::uint64_t>(offset));
    SlideInfo s;
    s.version = r.s32(r.index());
    error += std::to_string(s.version);
    if (s.version < 1 || s.version > 5) throw IoError("");
    s.mapping = mapping;
    const std::uint64_t start = r.index();
    (void)r.next_s32();  // version
    switch (s.version) {
      case 1: {
        s.toc_offset = r.next_s32();
        s.toc_count = r.next_s32();
        s.entries_offset = r.next_s32();
        s.entries_count = r.next_s32();
        s.entries_size = r.next_s32();
        r.set_index(start + static_cast<std::uint64_t>(static_cast<std::int64_t>(s.toc_offset)));
        s.toc = read_shorts(r, s.toc_count);
        r.set_index(start + static_cast<std::uint64_t>(static_cast<std::int64_t>(s.entries_offset)));
        // new byte[entriesCount][]: a negative count is NegativeArraySizeException, which ends the load.
        if (s.entries_count < 0) throw Failure{"java.lang.NegativeArraySizeException: " + std::to_string(s.entries_count)};
        // Only the first 65536 can be used (a toc entry is a u16): those are kept, the rest only
        // read, as far as the file has them; empty ones past those can't fail.
        for (std::int32_t i = 0; i < s.entries_count; ++i) {
          if (s.entries_size < 0) throw IoError("Invalid number of elements specified: " + std::to_string(s.entries_size));
          if (s.entries_size == 0 && i >= 0x10000) break;
          const auto bytes = r.next_bytes(static_cast<std::uint64_t>(s.entries_size));
          if (i >= 0x10000) continue;
          std::vector<std::uint8_t> entry(bytes.size());
          std::ranges::transform(bytes, entry.begin(), [](std::byte b) { return static_cast<std::uint8_t>(b); });
          s.bits.push_back(std::move(entry));
        }
        break;
      }
      case 2:
      case 4: {
        s.page_size = r.next_s32();
        s.page_starts_offset = r.next_s32();
        s.page_starts_count = r.next_s32();
        s.page_extras_offset = r.next_s32();
        s.page_extras_count = r.next_s32();
        s.delta_mask = r.next_s64();
        s.value_add = r.next_s64();
        // V4 positions the arrays absolutely in the file (as Ghidra does), V2 reads them right after;
        // setPointerIndex(int) takes the offset unsigned.
        if (s.version == 4) r.set_index(static_cast<std::uint32_t>(s.page_starts_offset));
        s.page_starts = read_shorts(r, s.page_starts_count);
        if (s.version == 4) r.set_index(static_cast<std::uint32_t>(s.page_extras_offset));
        s.page_extras = read_shorts(r, s.page_extras_count);
        break;
      }
      default: {  // 3, 5
        s.page_size = r.next_s32();
        s.page_starts_count = r.next_s32();
        (void)r.next_s32();  // pad
        s.value_add = r.next_s64();
        s.page_starts = read_shorts(r, s.page_starts_count);
        break;
      }
    }
    s.slide_info_offset = offset;
    return s;
  } catch (const IoError&) {
    log.append("DyldCacheSlideInfoCommon", error);
    return std::nullopt;
  }
}

/// A V2 or V4 page's chain.
void chain_v2_v4(const SlideInfo& s, const MappingReader& r, int pointer_size, std::int64_t segment_offset, std::int64_t page_offset, std::vector<Fixup>& out) {
  const std::int64_t value_mask = ~s.delta_mask;
  const int delta_shift = std::countr_zero(static_cast<std::uint64_t>(s.delta_mask)) & 63;  // 64 is Java's shift by 0
  // Java's long arithmetic, wrapping: a crafted delta runs the offset anywhere, and the read there fails.
  const auto wrap = [](std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); };
  for (std::int64_t delta = -1; delta != 0;) {
    const std::int64_t at = wrap(segment_offset, page_offset);
    if (s.version == 2) {
      std::int64_t v = pointer_size == 8 ? r.s64(static_cast<std::uint64_t>(at)) : static_cast<std::int64_t>(r.u32(static_cast<std::uint64_t>(at)));
      delta = (v & s.delta_mask) >> delta_shift;
      v &= value_mask;
      if (v != 0) out.push_back({at, static_cast<std::int64_t>(static_cast<std::uint64_t>(v) + static_cast<std::uint64_t>(s.value_add)), pointer_size});
    } else {
      std::int32_t c = r.s32(static_cast<std::uint64_t>(at));
      delta = (static_cast<std::int64_t>(c) & s.delta_mask) >> delta_shift;
      c = static_cast<std::int32_t>(static_cast<std::int64_t>(c) & value_mask);
      if ((static_cast<std::uint32_t>(c) & 0xFFFF8000U) == 0) {
      } else if ((static_cast<std::uint32_t>(c) & 0x3FFF8000U) == 0x3FFF8000U) {
        c = static_cast<std::int32_t>(static_cast<std::uint32_t>(c) | 0xC0000000U);
      } else {
        c = static_cast<std::int32_t>(static_cast<std::uint64_t>(static_cast<std::int64_t>(c)) + static_cast<std::uint64_t>(s.value_add));
      }
      out.push_back({at, c, 4});
    }
    page_offset = wrap(page_offset, static_cast<std::int64_t>(static_cast<std::uint64_t>(delta) * 4));
  }
}

/// NumericUtilities.convertBytesToString of a 16-byte UUID, or none.
std::optional<std::string> uuid_text(const std::optional<std::vector<std::byte>>& uuid) {
  if (!uuid) return std::nullopt;
  return hex_string(*uuid);
}

}  // namespace

std::string hex_string(std::span<const std::byte> bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  for (const std::byte b : bytes) {
    out += kDigits[static_cast<unsigned>(b) >> 4];
    out += kDigits[static_cast<unsigned>(b) & 0xf];
  }
  return out;
}

bool Architecture::is_x86() const { return name == "X86" || name == "X86_64" || name == "X86_64h"; }
bool Architecture::is_powerpc() const { return name == "POWERPC"; }

const Architecture* architecture_of(std::span<const std::byte> magic) {
  std::size_t first = 0, last = magic.size();
  while (first < last && static_cast<unsigned>(magic[first]) <= 0x20) ++first;
  while (last > first && static_cast<unsigned>(magic[last - 1]) <= 0x20) --last;
  const std::string_view trimmed(reinterpret_cast<const char*>(magic.data()) + first, last - first);
  for (const Architecture& a : kArchitectures) {
    if (a.signature == trimmed) return &a;
  }
  return nullptr;
}

bool is_dyld_cache(const ByteProvider& provider) {
  if (provider.length() < 16) return false;
  return architecture_of(provider.bytes().first(16)) != nullptr;
}

bool MappingInfo::contains(std::uint64_t v, bool is_address) const {
  const auto start = static_cast<std::uint64_t>(is_address ? address : file_offset);
  return v >= start && v < start + static_cast<std::uint64_t>(size);
}

std::vector<NList> LocalSymbolsInfo::nlists_for(std::int64_t dylib_offset) const {
  for (const LocalSymbolsEntry& e : entries) {
    if (e.dylib_offset != dylib_offset) continue;
    // subList(start, start + count), the sum an int's; subListRangeCheck's unchecked exceptions
    // end the load.
    const std::int32_t from = e.nlist_start;
    const auto to = static_cast<std::int32_t>(static_cast<std::uint32_t>(e.nlist_start) + static_cast<std::uint32_t>(e.nlist_count));
    if (from < 0) throw Failure{"java.lang.IndexOutOfBoundsException: fromIndex = " + std::to_string(from)};
    if (to > static_cast<std::int64_t>(nlists.size())) throw Failure{"java.lang.IndexOutOfBoundsException: toIndex = " + std::to_string(to)};
    if (from > to) throw Failure{"java.lang.IllegalArgumentException: fromIndex(" + std::to_string(from) + ") > toIndex(" + std::to_string(to) + ")"};
    return {nlists.begin() + from, nlists.begin() + to};
  }
  return {};
}

Header::Header(const ByteProvider& p) : provider(&p) {
  BinaryReader r(p, true);
  magic = r.next_bytes(16);
  mapping_offset = r.next_s32();
  mapping_count = r.next_s32();
  images_offset_old = r.next_s32();
  images_count_old = r.next_s32();
  dyld_base_address = r.next_s64();
  // Each group past the fixed prefix is read while the pointer is still short of mappingOffset.
  const auto more = [&] { return static_cast<std::int64_t>(r.index()) < static_cast<std::int64_t>(mapping_offset); };
  const auto skip_long = [&] { if (more()) (void)r.next_s64(); };
  const auto skip_int = [&] { if (more()) (void)r.next_s32(); };
  if (more()) {
    code_signature_offset = r.next_s64();
    code_signature_size = r.next_s64();
  }
  if (more()) {
    slide_info_offset = r.next_s64();
    slide_info_size = r.next_s64();
  }
  if (more()) {
    local_symbols_offset = r.next_s64();
    local_symbols_size = r.next_s64();
  }
  if (more()) uuid = r.next_bytes(16);
  if (more()) cache_type = r.next_s64();
  if (more()) branch_pools_offset = r.next_s32();
  if (more()) branch_pools_count = r.next_s32();
  skip_long();  // accelerateInfoAddr / dyldInCacheMH
  skip_long();  // accelerateInfoSize / dyldInCacheEntry
  if (more()) images_text_offset = r.next_s64();
  if (more()) images_text_count = r.next_s64();
  for (int i = 0; i < 8; ++i) skip_long();   // patchInfoAddr (0x98) to progClosuresTrieSize (0xD0)
  skip_int();                                 // platform
  skip_int();                                 // dyldInfo
  for (int i = 0; i < 11; ++i) skip_long();  // sharedRegionStart to otherTrieSize
  if (more()) mapping_with_slide_offset = r.next_s32();
  if (more()) mapping_with_slide_count = r.next_s32();
  for (int i = 0; i < 5; ++i) skip_long();  // dylibsPBLStateArrayAddrUnused to programTrieAddr
  for (int i = 0; i < 4; ++i) skip_int();   // programTrieSize, osVersion, altPlatform, altOsVersion
  skip_long();                               // swiftOptsOffset
  skip_long();                               // swiftOptsSize
  if (more()) sub_cache_array_offset = r.next_s32();
  if (more()) sub_cache_array_count = r.next_s32();
  if (more()) {
    auto bytes = r.next_bytes(16);
    if (std::ranges::any_of(bytes, [](std::byte b) { return b != std::byte{0}; })) symbol_file_uuid = std::move(bytes);
  }
  for (int i = 0; i < 4; ++i) skip_long();  // rosetta
  if (more()) images_offset = r.next_s32();
  if (more()) images_count = r.next_s32();
  if (more()) cache_sub_type = r.next_s32();
  skip_int();                                // padding
  for (int i = 0; i < 6; ++i) skip_long();  // objcOpts to dynamicDataMaxSize
  skip_int();                                // tproMappingsOffset
  skip_int();                                // tproMappingsCount
  for (int i = 0; i < 4; ++i) skip_long();  // functionVariantInfo, prewarmingData
  header_size = static_cast<int>(r.index());
  base_address = r.s64(static_cast<std::uint64_t>(static_cast<std::int64_t>(mapping_offset)));
  architecture = architecture_of(magic);
}

void Header::parse(bool local_symbols, MessageLog& log) {
  const BinaryReader base(*provider, true);
  constexpr const char* kOrigin = "DyldCacheHeader";
  try {  // parseMappingInfo
    BinaryReader r = base.clone(static_cast<std::uint32_t>(mapping_offset));
    for (std::int32_t i = 0; i < mapping_count; ++i) mappings.push_back(read_mapping(r, false));
  } catch (const IoError&) {
    log.append(kOrigin, "Failed to parse dyld_cache_mapping_info.");
  }
  {  // parseImageInfo
    const std::int32_t offset = images_offset != 0 ? images_offset : images_offset_old;
    const std::int32_t count = images_offset != 0 ? images_count : images_count_old;
    if (offset != 0) {
      try {
        BinaryReader r = base.clone(static_cast<std::uint32_t>(offset));
        for (std::int32_t i = 0; i < count; ++i) {
          ImageInfo image;
          image.address = r.next_s64();
          image.mod_time = r.next_s64();
          image.inode = r.next_s64();
          image.path_file_offset = r.next_s32();
          (void)r.next_s32();  // pad
          image.path = base.ascii_string(static_cast<std::uint64_t>(static_cast<std::int64_t>(image.path_file_offset)));
          images.push_back(std::move(image));
        }
      } catch (const IoError&) {
        log.append(kOrigin, "Failed to parse dyld_cache_image_info.");
      }
    }
  }
  parse_local_symbols(local_symbols, log);
  if (branch_pools_offset != 0) {  // parseBranchPools
    try {
      BinaryReader r = base.clone(static_cast<std::uint32_t>(branch_pools_offset));
      for (std::int32_t i = 0; i < branch_pools_count; ++i) branch_pools.push_back(r.next_s64());
    } catch (const IoError&) {
      log.append(kOrigin, "Failed to parse pool addresses.");
    }
  }
  if (images_text_offset != 0) {  // parseImageTextInfo: read, kept for nothing here
    try {
      BinaryReader r = base.clone(static_cast<std::uint64_t>(images_text_offset));
      for (std::int64_t i = 0; i < images_text_count; ++i) {
        (void)r.next_bytes(16);
        (void)r.next_s64();
        (void)r.next_s32();
        const std::int32_t path = r.next_s32();
        (void)base.ascii_string(static_cast<std::uint64_t>(static_cast<std::int64_t>(path)));
      }
    } catch (const IoError&) {
      log.append(kOrigin, "Failed to parse dyld_cache_image_text_info.");
    }
  }
  if (sub_cache_array_offset != 0) {  // parseSubcaches
    if (!sub_cache_array_count) throw Failure{"java.lang.NullPointerException: subCacheArrayCount"};
    try {
      BinaryReader r = base.clone(static_cast<std::uint32_t>(sub_cache_array_offset));
      for (std::int32_t i = 0; i < *sub_cache_array_count; ++i) {
        SubcacheEntry e;
        e.uuid = hex_string(r.next_bytes(16));
        e.cache_vm_offset = r.next_s64();
        if (r.u8(r.index()) == '.') {  // v2: a 32-byte extension follows
          const auto bytes = r.next_bytes(32);
          const auto end = std::ranges::find(bytes, std::byte{0});
          std::string ext;
          for (auto it = bytes.begin(); it != end; ++it) {
            const auto c = static_cast<unsigned char>(*it);
            ext += c < 0x80 ? std::string(1, static_cast<char>(c)) : std::string("\xEF\xBF\xBD");
          }
          e.extension = ext;
        }
        subcaches.push_back(std::move(e));
      }
    } catch (const IoError&) {
      log.append(kOrigin, "Failed to parse dyld_subcache_entry.");
    }
  }
  if (mapping_with_slide_count > 0) {  // parseCacheMappingSlideInfo
    try {
      BinaryReader r = base.clone(static_cast<std::uint32_t>(mapping_with_slide_offset));
      for (std::int32_t i = 0; i < mapping_with_slide_count; ++i) mapping_and_slide_infos.push_back(read_mapping(r, true));
    } catch (const IoError&) {
      log.append(kOrigin, "Failed to parse dyld_cache_mapping_info.");
    }
  }
  if (has_slide_info()) {  // parseSlideInfos
    if (slide_info_offset != 0 && mappings.size() > 1) {
      if (auto s = parse_slide_info(base, slide_info_offset, mappings[1], log)) {
        s->mapping_index = 1;
        slide_infos.push_back(std::move(*s));
      }
    } else {
      for (std::size_t i = 0; i < mapping_and_slide_infos.size(); ++i) {
        const MappingInfo& m = mapping_and_slide_infos[i];
        if (m.slide_info_file_offset == 0) continue;
        if (i >= mappings.size()) throw Failure{"java.lang.IndexOutOfBoundsException: Index " + std::to_string(i) + " out of bounds for length " + std::to_string(mappings.size())};
        if (auto s = parse_slide_info(base, m.slide_info_file_offset, mappings[i], log)) {
          s->mapping_index = i;
          slide_infos.push_back(std::move(*s));
        }
      }
    }
  }
}

void Header::parse_local_symbols(bool parse, MessageLog& log) {
  const BinaryReader base(*provider, true);
  constexpr const char* kOrigin = "DyldCacheHeader";
  if (parse && local_symbols_offset != 0) {
    std::optional<LocalSymbolsInfo> info;
    try {
      BinaryReader r = base.clone(static_cast<std::uint64_t>(local_symbols_offset));
      LocalSymbolsInfo l;
      l.start = local_symbols_offset;
      l.nlist_offset = r.next_s32();
      l.nlist_count = r.next_s32();
      l.strings_offset = r.next_s32();
      l.strings_size = r.next_s32();
      l.entries_offset = r.next_s32();
      l.entries_count = r.next_s32();
      info = std::move(l);
    } catch (const IoError&) {
      log.append(kOrigin, "Failed to parse dyld_cache_local_symbols_info.");
    }
    if (info) {
      if (architecture == nullptr) throw Failure{"java.lang.NullPointerException: no architecture"};
      info->is32bit = !(architecture->cpu_type == kCpuTypeArm64 || architecture->cpu_type == kCpuTypeX86_64);
      info->use64bit_offsets = images_offset_old == 0;
      // parseNList: the nlists, then each one's string (any failure leaves it empty).
      try {
        BinaryReader n = base.clone(static_cast<std::uint64_t>(info->start + info->nlist_offset));
        for (std::int32_t i = 0; i < info->nlist_count; ++i) {
          NList e;
          e.strx = n.next_s32();
          e.type = n.next_u8();
          e.sect = n.next_u8();
          e.desc = n.next_s16();
          e.value = info->is32bit ? static_cast<std::int64_t>(n.next_u32()) : n.next_s64();
          info->nlists.push_back(e);
        }
        for (NList& e : info->nlists) {
          e.string = "";
          if (e.strx == 0) continue;
          try {
            e.string = base.ascii_string(static_cast<std::uint64_t>(info->start + info->strings_offset + e.strx));
          } catch (const IoError&) {
          }
        }
      } catch (const IoError&) {
        log.append("DyldCacheAccelerateInfo", "Failed to parse nlist.");
      }
      try {  // parseLocalSymbols
        BinaryReader r = base.clone(static_cast<std::uint64_t>(info->start + info->entries_offset));
        for (std::int32_t i = 0; i < info->entries_count; ++i) {
          LocalSymbolsEntry e;
          e.dylib_offset = info->use64bit_offsets ? r.next_s64() : static_cast<std::int64_t>(r.next_s32());
          e.nlist_start = r.next_s32();
          e.nlist_count = r.next_s32();
          info->entries.push_back(e);
        }
      } catch (const IoError&) {
        log.append("DyldCacheAccelerateInfo", "Failed to parse dyld_cache_local_symbols_entry.");
      }
      local_symbols_info = std::move(info);
    }
  }
}

bool Header::has_slide_info() const {
  if (slide_info_size != 0) return true;
  return std::ranges::any_of(mapping_and_slide_infos, [](const MappingInfo& m) { return m.slide_info_file_size != 0; });
}

std::uint64_t MappingReader::value(std::uint64_t at, int n) const {
  const auto index = static_cast<std::int64_t>(at);
  if (index < 0 || index >= size_) throw IoError("Invalid index: " + std::to_string(index));
  if (n > size_ - index) throw IoError("Unable to read past EOF: " + std::to_string(index) + ", " + std::to_string(n));
  // FileByteProvider's own checks, at the file offset (ByteProvider::read shows a negative one as such).
  const auto absolute = static_cast<std::uint64_t>(offset_) + static_cast<std::uint64_t>(index);
  const std::span<const std::byte> b = file_.read(absolute, static_cast<std::uint64_t>(n));
  std::uint64_t v = 0;
  for (int i = 0; i < n; ++i) v |= static_cast<std::uint64_t>(b[static_cast<std::size_t>(little_ ? i : n - 1 - i)]) << (8 * i);
  return v;
}

std::vector<Fixup> slide_fixups(const SlideInfo& s, const MappingReader& r, int pointer_size, MessageLog& log) {
  std::vector<Fixup> out;
  if (s.version == 1) {
    for (std::int32_t toc_index = 0; toc_index < static_cast<std::int32_t>(s.toc.size()); ++toc_index) {
      const std::uint16_t entry_index = s.toc[static_cast<std::size_t>(toc_index)];
      if (entry_index >= s.entries_count) {
        log.append("Entry too big! [" + std::to_string(toc_index) + "] " + std::to_string(entry_index) + " " + std::to_string(s.entries_count) + " " +
                   std::to_string(s.entries_count));  // bits.length
        continue;
      }
      const std::vector<std::uint8_t>& entry = s.bits[entry_index];
      const std::int64_t segment_offset = 4096LL * toc_index;
      for (int byte = 0; byte < 128; ++byte) {
        if (byte >= static_cast<int>(entry.size())) {
          throw Failure{"java.lang.ArrayIndexOutOfBoundsException: Index " + std::to_string(byte) + " out of bounds for length " + std::to_string(entry.size())};
        }
        const std::uint8_t bitmap = entry[static_cast<std::size_t>(byte)];
        for (int bit = 0; bit < 8 && bitmap != 0; ++bit) {
          if ((bitmap & (1U << bit)) == 0) continue;
          const std::int64_t at = segment_offset + byte * 32 + bit * 4;
          out.push_back({at, r.s64(static_cast<std::uint64_t>(at)), 8});
        }
      }
    }
    return out;
  }
  for (std::int32_t index = 0; index < static_cast<std::int32_t>(s.page_starts.size()); ++index) {
    const auto segment_offset = static_cast<std::int64_t>(static_cast<std::int32_t>(static_cast<std::uint32_t>(s.page_size) * static_cast<std::uint32_t>(index)));
    std::uint32_t page_entry = s.page_starts[static_cast<std::size_t>(index)];
    if (s.version == 2 || s.version == 4) {
      if (s.version == 2 ? page_entry == 0x4000 : page_entry == 0xFFFF) continue;
      if ((page_entry & 0x8000) != 0) {
        std::uint32_t extra = page_entry & 0x3fff;
        do {
          if (extra >= s.page_extras.size()) {
            throw Failure{"java.lang.ArrayIndexOutOfBoundsException: Index " + std::to_string(extra) + " out of bounds for length " + std::to_string(s.page_extras.size())};
          }
          page_entry = s.page_extras[extra];
          chain_v2_v4(s, r, pointer_size, segment_offset, static_cast<std::int64_t>(page_entry & 0x3fff) * 4, out);
          ++extra;
        } while ((page_entry & 0x8000) == 0);
      } else {
        chain_v2_v4(s, r, pointer_size, segment_offset, static_cast<std::int64_t>(page_entry) * 4, out);
      }
      continue;
    }
    if (page_entry == 0xFFFF) continue;
    std::int64_t page_offset = static_cast<std::int64_t>(page_entry / 8) * 8;
    for (std::int64_t delta = -1; delta != 0;) {
      const std::int64_t at = segment_offset + page_offset;
      const auto v = static_cast<std::uint64_t>(r.s64(static_cast<std::uint64_t>(at)));
      std::uint64_t value = 0;
      if (s.version == 3) {
        delta = static_cast<std::int64_t>((v & (0x7FFULL << 51)) >> 51);
        value = (v >> 63) != 0 ? (v & 0xFFFFFFFFULL) + static_cast<std::uint64_t>(s.value_add)
                               : ((v & 0x0007F80000000000ULL) << 13) | (v & 0x000007FFFFFFFFFFULL);
      } else {  // V5: DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE
        delta = static_cast<std::int64_t>((v >> 52) & 0x7FF);
        value = (v & 0x3FFFFFFFFULL) + static_cast<std::uint64_t>(s.value_add);
        if ((v >> 63) == 0) value |= ((v >> 34) & 0xff) << 56;
      }
      out.push_back({at, static_cast<std::int64_t>(value), 8});
      page_offset += delta * 8;
    }
  }
  return out;
}

SplitCache::SplitCache(const ByteProvider& base, bool local_symbols, MessageLog& log, const Files& files) : base_(&base) {
  headers_.push_back(std::make_unique<Header>(base));
  headers_.back()->parse(local_symbols, log);
  names_.push_back(base.name());
  const Header& head = *headers_.front();
  if (head.subcaches.empty() && !head.symbol_file_uuid) return;
  // findSplitDyldCacheFiles: "<base>.<more>", not ".map", sorted by name (String.compareTo).
  std::vector<std::string> siblings;
  if (files.list) {
    for (const std::string& name : files.list()) {
      std::string lower = name;
      std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      if (name.starts_with(base.name() + ".") && !lower.ends_with(".map")) siblings.push_back(name);
    }
  }
  std::ranges::stable_sort(siblings);
  std::map<std::optional<std::string>, std::string> uuid_to_file;
  for (const std::string& name : siblings) {
    auto provider = files.open(name);
    if (!provider) throw IoError(provider.error().message);
    if (!is_dyld_cache(*provider)) continue;
    siblings_.push_back(std::move(*provider));
    headers_.push_back(std::make_unique<Header>(siblings_.back()));
    headers_.back()->parse(local_symbols, log);
    names_.push_back(name);
    uuid_to_file[uuid_text(headers_.back()->uuid)] = name;
  }
  for (const SubcacheEntry& e : head.subcaches) {
    const auto it = uuid_to_file.find(e.uuid);
    if (it == uuid_to_file.end()) throw IoError("Missing subcache: " + (e.extension ? base.name() + *e.extension + " - " : std::string()) + e.uuid);
    log.append("Including subcache: " + it->second + " - " + e.uuid);
  }
  if (const auto symbols = uuid_text(head.symbol_file_uuid)) {
    const auto it = uuid_to_file.find(*symbols);
    if (it == uuid_to_file.end()) throw IoError("Missing symbols subcache: " + base.name() + ".symbols - " + *symbols);
    log.append("Including symbols subcache: " + it->second + " - " + *symbols);
  }
}

const LocalSymbolsInfo* SplitCache::local_symbols() const {
  for (const auto& h : headers_) {
    if (h->local_symbols_info) return &*h->local_symbols_info;
  }
  return nullptr;
}

std::vector<SplitCache::ImageRecord> SplitCache::image_records() const {
  std::vector<ImageRecord> out;
  std::unordered_set<std::int64_t> seen;
  for (const auto& header : headers_) {
    for (const ImageInfo& image : header->images) {
      if (seen.contains(image.address)) continue;
      for (std::size_t i = 0; i < headers_.size(); ++i) {
        // The break leaves only the mapping loop: every header holding it gives a record.
        for (const MappingInfo& m : headers_[i]->mappings) {
          if (m.contains(static_cast<std::uint64_t>(image.address), true)) {
            out.push_back({&image, i});
            seen.insert(image.address);
            break;
          }
        }
      }
    }
  }
  return out;
}

}  // namespace geryon::loaders::dyld
