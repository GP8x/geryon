#pragma once

// The dyld shared cache (ghidra.app.util.bin.format.macho.dyld and DyldCacheUtils), as far as the
// library search path needs it: the header and its tables, slide info, and a cache split
// over several files.

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "geryon/loaders/bytes.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders::dyld {

/// What Java throws while reading that isn't an IOException (an index out of bounds, a null): it
/// ends the load, where an IOException ends only what was being read.
struct Failure {
  std::string message;
};

/// DyldArchitecture: a cache's magic, and what it says.
struct Architecture {
  std::string_view name, signature, processor;
  std::int32_t cpu_type = 0, cpu_subtype = 0;
  bool big_endian = false, is64 = false;
  [[nodiscard]] bool is_x86() const;
  [[nodiscard]] bool is_powerpc() const;
  [[nodiscard]] bool is_arm() const { return !is_x86() && !is_powerpc(); }
};
/// getArchitecture(new String(magic).trim()): the 16 bytes less the ones up to 0x20 at either end.
[[nodiscard]] const Architecture* architecture_of(std::span<const std::byte> magic);
/// DyldCacheUtils.isDyldCache(ByteProvider): its first 16 bytes are a known magic.
[[nodiscard]] bool is_dyld_cache(const ByteProvider& provider);

/// dyld_cache_mapping_info (and the mapping-and-slide info's same fields).
struct MappingInfo {
  std::int64_t address = 0, size = 0, file_offset = 0;
  std::int64_t slide_info_file_offset = 0, slide_info_file_size = 0, flags = 0;  ///< mapping-and-slide only
  std::int32_t max_prot = 0, init_prot = 0;
  /// contains: unsigned, wrapping.
  [[nodiscard]] bool contains(std::uint64_t v, bool is_address) const;
};

struct ImageInfo {
  std::int64_t address = 0, mod_time = 0, inode = 0;
  std::int32_t path_file_offset = 0;
  std::string path;
};

struct SubcacheEntry {
  std::string uuid;  ///< lowercase hex
  std::int64_t cache_vm_offset = 0;
  std::optional<std::string> extension;  ///< v2's
};

/// NList, as a local symbols table holds them; its string is null if the nlists couldn't all be read.
struct NList {
  std::int32_t strx = 0;
  std::uint8_t type = 0, sect = 0;
  std::int16_t desc = 0;
  std::int64_t value = 0;
  std::optional<std::string> string;
};

struct LocalSymbolsEntry {
  std::int64_t dylib_offset = 0;
  std::int32_t nlist_start = 0, nlist_count = 0;
};

/// dyld_cache_local_symbols_info and what it points at.
struct LocalSymbolsInfo {
  std::int64_t start = 0;
  std::int32_t nlist_offset = 0, nlist_count = 0, strings_offset = 0, strings_size = 0, entries_offset = 0, entries_count = 0;
  bool is32bit = false, use64bit_offsets = false;
  std::vector<NList> nlists;
  std::vector<LocalSymbolsEntry> entries;
  /// getNList(dylibOffset): the first entry's nlists; none without one. Failure where its bounds
  /// are out of range (Java's unchecked exceptions).
  [[nodiscard]] std::vector<NList> nlists_for(std::int64_t dylib_offset) const;
};

/// One slide info, any version (dyld_cache_slide_info to dyld_cache_slide_info5), as read.
struct SlideInfo {
  int version = 0;
  std::int64_t slide_info_offset = 0;
  MappingInfo mapping;
  std::size_t mapping_index = 0;  ///< which of the header's mappings it's for
  // V1
  std::int32_t toc_offset = 0, toc_count = 0, entries_offset = 0, entries_count = 0, entries_size = 0;
  std::vector<std::uint16_t> toc;
  std::vector<std::vector<std::uint8_t>> bits;  ///< the first 65536 entries, all a toc can name
  // V2 to V5
  std::int32_t page_size = 0, page_starts_offset = 0, page_starts_count = 0, page_extras_offset = 0, page_extras_count = 0;
  std::int64_t delta_mask = 0, value_add = 0;  ///< V3's auth_value_add is value_add
  std::vector<std::uint16_t> page_starts, page_extras;
};

/// DyldFixup, as slide infos make them: an offset from the mapping's start, its new value, and 4
/// or 8 bytes.
struct Fixup {
  std::int64_t offset = 0, value = 0;
  int size = 0;
};
/// The reader getSlideFixups reads a mapping with: a ByteProviderWrapper over the mapping's file
/// bytes, so an index outside [0, size) is "Invalid index" and a read past size "Unable to read
/// past EOF", both relative to the mapping; then the file's own checks, at absolute offsets.
class MappingReader {
 public:
  MappingReader(const ByteProvider& file, std::int64_t offset, std::int64_t size, bool little) : file_(file), offset_(offset), size_(size), little_(little) {}
  [[nodiscard]] std::uint32_t u32(std::uint64_t at) const { return static_cast<std::uint32_t>(value(at, 4)); }
  [[nodiscard]] std::int32_t s32(std::uint64_t at) const { return static_cast<std::int32_t>(value(at, 4)); }
  [[nodiscard]] std::int64_t s64(std::uint64_t at) const { return static_cast<std::int64_t>(value(at, 8)); }

 private:
  [[nodiscard]] std::uint64_t value(std::uint64_t at, int n) const;
  const ByteProvider& file_;
  std::int64_t offset_, size_;
  bool little_;
};

/// getSlideFixups: `reader` over the mapping's file bytes (index 0 its start), the pointer size the
/// architecture's. IoError where a read runs out of them; V1's "Entry too big!" to `log`.
[[nodiscard]] std::vector<Fixup> slide_fixups(const SlideInfo& info, const MappingReader& reader, int pointer_size, MessageLog& log);

/// DyldCacheHeader: its fields as far as its size (mappingOffset) goes, then its tables.
class Header {
 public:
  /// The constructor's reads; IoError as Java's IOException.
  explicit Header(const ByteProvider& provider);
  /// parseFromFile: each table, what fails logged and the rest kept.
  void parse(bool local_symbols, MessageLog& log);
  /// parseLocalSymbolsInfo: the local symbols, if asked for and there are some.
  void parse_local_symbols(bool parse, MessageLog& log);

  const ByteProvider* provider = nullptr;
  std::vector<std::byte> magic;
  std::int32_t mapping_offset = 0, mapping_count = 0, images_offset_old = 0, images_count_old = 0;
  std::int64_t dyld_base_address = 0;
  std::int64_t code_signature_offset = 0, code_signature_size = 0, slide_info_offset = 0, slide_info_size = 0;
  std::int64_t local_symbols_offset = 0, local_symbols_size = 0;
  std::optional<std::vector<std::byte>> uuid;
  std::int64_t cache_type = 0;
  std::int32_t branch_pools_offset = 0, branch_pools_count = 0;
  std::int64_t images_text_offset = 0, images_text_count = 0;
  std::int32_t mapping_with_slide_offset = 0, mapping_with_slide_count = 0;
  std::int32_t sub_cache_array_offset = 0;
  std::optional<std::int32_t> sub_cache_array_count;
  std::optional<std::vector<std::byte>> symbol_file_uuid;  ///< none if absent or all zero
  std::int32_t images_offset = 0, images_count = 0;
  std::optional<std::int32_t> cache_sub_type;
  int header_size = 0;
  std::int64_t base_address = 0;  ///< the first mapping's address, read from the file
  const Architecture* architecture = nullptr;

  std::vector<MappingInfo> mappings, mapping_and_slide_infos;
  std::vector<ImageInfo> images;
  std::vector<std::int64_t> branch_pools;
  std::vector<SubcacheEntry> subcaches;
  std::optional<LocalSymbolsInfo> local_symbols_info;
  std::vector<SlideInfo> slide_infos;

  [[nodiscard]] bool has_slide_info() const;
  [[nodiscard]] bool is_subcache() const { return sub_cache_array_count && *sub_cache_array_count == 0 && !symbol_file_uuid; }
};

/// DyldCacheUtils.SplitDyldCache: the base cache, then every sibling file named "<base>.<more>"
/// (not ".map") that's a cache, by name. `sibling` opens a sibling by its path; `siblings` lists
/// the base's folder.
class SplitCache {
 public:
  struct Files {
    /// getListing of the base's parent: the names, in the file system's order.
    std::function<std::vector<std::string>()> list;
    /// getByteProvider of a sibling by its name.
    std::function<Result<ByteProvider>(const std::string&)> open;
  };
  SplitCache(const ByteProvider& base, bool local_symbols, MessageLog& log, const Files& files);

  [[nodiscard]] std::size_t size() const { return headers_.size(); }
  [[nodiscard]] const ByteProvider& provider(std::size_t i) const { return i == 0 ? *base_ : siblings_[i - 1]; }
  [[nodiscard]] const Header& header(std::size_t i) const { return *headers_[i]; }
  [[nodiscard]] Header& header(std::size_t i) { return *headers_[i]; }
  [[nodiscard]] const std::string& name(std::size_t i) const { return names_[i]; }
  /// getLocalSymbolInfo: the first header's that has one.
  [[nodiscard]] const LocalSymbolsInfo* local_symbols() const;

  /// getImageRecords: each image, and the file whose mapping holds its address.
  struct ImageRecord {
    const ImageInfo* image = nullptr;
    std::size_t split_index = 0;
  };
  [[nodiscard]] std::vector<ImageRecord> image_records() const;

 private:
  const ByteProvider* base_;
  std::deque<ByteProvider> siblings_;  ///< a deque: each header holds on to its file's
  std::vector<std::unique_ptr<Header>> headers_;
  std::vector<std::string> names_;
};

/// DyldCacheFileSystem: a mounted cache's files, each a dylib (packed by ExtractedMacho) or a gap
/// of a mapping between dylibs (a Mach-O of its own), and how each is made.
class CacheFs {
 public:
  /// An open-closed range of addresses, (low, high], as Guava's Range.openClosed.
  using Range = std::pair<std::int64_t, std::int64_t>;
  struct Entry {
    std::string path;
    std::size_t split_index = 0;
    std::vector<Range> ranges;  ///< coalesced, by signed order
    std::optional<std::size_t> mapping_index;  ///< a mapping gap's mapping
    std::string component;                     ///< and getComponentName's name for it
  };
  /// DyldCacheFileSystemFactory: probed (a cache's magic, a header that reads, not a subcache;
  /// none if not), then mounted. Without `probe`, mounted as an FSRL naming the type mounts it.
  /// IoError (or Failure) for one it takes but can't mount, Java's message.
  [[nodiscard]] static std::shared_ptr<CacheFs> mount(const ByteProvider& base, const SplitCache::Files& files, bool probe = true);
  [[nodiscard]] const std::vector<Entry>& entries() const { return entries_; }
  /// getByteProvider's bytes for an entry: IoError (or Failure) where Java throws.
  [[nodiscard]] std::vector<std::byte> extract(std::size_t entry);

  CacheFs(const ByteProvider& base, const SplitCache::Files& files);

 private:
  [[nodiscard]] std::vector<std::byte> extract_mapping(const Entry& e);
  [[nodiscard]] std::vector<std::byte> extract_dylib(const Entry& e);
  /// DyldCacheSlidProvider.readBytes: the mapping's file bytes with its slide fixups in.
  [[nodiscard]] std::vector<std::byte> slid(std::size_t split_index, std::size_t mapping_index, std::int64_t offset, std::int64_t length);
  void fixups();

  MessageLog log_;
  ByteProvider base_;
  SplitCache split_;
  std::vector<Entry> entries_;
  /// The slide fixups by (split index, mapping index), each by file offset (the last one wins).
  std::optional<std::map<std::pair<std::size_t, std::size_t>, std::unordered_map<std::int64_t, Fixup>>> fixups_;
  bool local_symbols_ = false;
};

/// NumericUtilities.convertBytesToString: lowercase hex, two digits a byte.
[[nodiscard]] std::string hex_string(std::span<const std::byte> bytes);

}  // namespace geryon::loaders::dyld
