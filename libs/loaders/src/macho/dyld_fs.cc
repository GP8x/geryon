// DyldCacheFileSystem, DyldCacheExtractor and ExtractedMacho: a dyld shared cache mounted
// as a file system of its dylibs and its mappings' gaps, each extracted as a Mach-O of its own.

#include <algorithm>
#include <cstdio>
#include <set>

#include "dyld_cache.hh"
#include "geryon/formats/macho/macho_header.hh"

namespace geryon::loaders::dyld {

namespace macho = formats::macho;

namespace {

constexpr std::string_view kFooter = "Ghidra DYLD extraction v1";

/// SegmentCommand.getVMaddress: a kernel cache's chained-fixup address made canonical.
std::int64_t vm_address(std::uint64_t vmaddr) {
  if ((vmaddr & 0xfff000000000ULL) == 0xfff000000000ULL) vmaddr |= 0xffff000000000000ULL;
  return static_cast<std::int64_t>(vmaddr);
}

/// Java's long arithmetic, which wraps.
std::int64_t add(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); }
std::int64_t sub(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) - static_cast<std::uint64_t>(b)); }

/// The helpful NullPointerException ExtractedMacho's textSegment.getVMaddress() gives without a __TEXT.
constexpr std::string_view kNoText =
    "java.lang.NullPointerException: Cannot invoke \"ghidra.app.util.bin.format.macho.commands.SegmentCommand.getVMaddress()\" because \"this.textSegment\" is null";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// TreeRangeSet.add of an open-closed range: kept by lower bound, merged with any it touches.
void add_range(std::vector<CacheFs::Range>& set, CacheFs::Range r) {
  if (r.first == r.second) return;  // empty
  std::vector<CacheFs::Range> out;
  for (const CacheFs::Range& x : set) {
    if (x.second < r.first || r.second < x.first) {
      out.push_back(x);
    } else {
      r = {std::min(r.first, x.first), std::max(r.second, x.second)};
    }
  }
  out.push_back(r);
  std::ranges::sort(out);
  set = std::move(out);
}

/// TreeRangeSet.removeAll: what's left of `range` outside every range of `set`.
std::vector<CacheFs::Range> subtract(CacheFs::Range range, const std::vector<CacheFs::Range>& set) {
  std::vector<CacheFs::Range> pieces{range};
  for (const CacheFs::Range& cut : set) {
    std::vector<CacheFs::Range> next;
    for (const CacheFs::Range& p : pieces) {
      if (cut.second <= p.first || p.second <= cut.first) {
        next.push_back(p);
        continue;
      }
      if (p.first < cut.first) next.push_back({p.first, cut.first});
      if (cut.second < p.second) next.push_back({cut.second, p.second});
    }
    pieces = std::move(next);
  }
  std::erase_if(pieces, [](const CacheFs::Range& p) { return p.first == p.second; });
  return pieces;
}

/// Range.openClosed: an upper bound below the lower one is IllegalArgumentException.
CacheFs::Range open_closed(std::int64_t low, std::int64_t high) {
  if (high < low) throw Failure{"java.lang.IllegalArgumentException: Invalid range: (" + std::to_string(low) + ".." + std::to_string(high) + "]"};
  return {low, high};
}

/// DyldCacheFileSystem.getComponentName.
std::string component_name(const std::optional<MappingInfo>& msi) {
  if (!msi) return "DYLD";
  const std::int64_t f = msi->flags;
  if ((f & 0x2) != 0) return "DATA_DIRTY";
  if ((f & 0x4) != 0) return (f & 0x1) != 0 ? "AUTH_CONST" : "DATA_CONST";
  if ((f & 0x8) != 0) return "TEXT_STUBS";
  if ((f & 0x10) != 0) return "DATA_CONFIG";
  if ((f & 0x1) != 0) return "AUTH";
  if ((f & 0x20) != 0) return "DATA_RO";
  if ((f & 0x40) != 0) return "DATA_CONST_TPRO";
  return "DYLD";
}

/// A MachException's message as IOException(e) gives it.
bool mach_exception(const std::string& message) {
  return message.starts_with("Invalid Mach-O binary.") || message.starts_with("Invalid number of load commands") ||
         message.starts_with("Segment name cannot exceed 16 bytes");
}

/// System.arraycopy's check of where `length` bytes go in a byte[] of `size`, with HotSpot's message.
void arraycopy_check(std::int64_t at, std::size_t length, std::size_t size) {
  const std::string array = " out of bounds for byte[" + std::to_string(size) + "]";
  if (at < 0) throw Failure{"java.lang.ArrayIndexOutOfBoundsException: arraycopy: destination index " + std::to_string(at) + array};
  if (static_cast<std::uint64_t>(at) + length > size) {
    throw Failure{"java.lang.ArrayIndexOutOfBoundsException: arraycopy: last destination index " + std::to_string(static_cast<std::uint64_t>(at) + length) + array};
  }
}

void put(std::vector<std::byte>& out, std::size_t at, std::uint64_t v, int size, bool little = true) {
  for (int i = 0; i < size; ++i) out[at + static_cast<std::size_t>(i)] = static_cast<std::byte>(v >> (8 * (little ? i : size - 1 - i)));
}

/// A local symbol's string as NList holds it (US-ASCII decoded, every byte past 0x7f U+FFFD), as
/// getBytes(US_ASCII) writes it back: each of those a '?'.
std::string ascii_bytes(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size();) {
    if (s.substr(i, 3) == "\xEF\xBF\xBD") {
      out += '?';
      i += 3;
    } else {
      out += s[i++];
    }
  }
  return out;
}

/// A Mach-O's own symbol's string, read as raw bytes, as NList's US-ASCII string writes back:
/// every byte past 0x7f a '?'.
std::string ascii_raw(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    if (static_cast<unsigned char>(c) > 0x7f) c = '?';
  }
  return out;
}

}  // namespace

std::shared_ptr<CacheFs> CacheFs::mount(const ByteProvider& base, const SplitCache::Files& files, bool probe) {
  // DyldCacheFileSystemFactory.probe: a cache's magic, a header that reads, and not a subcache.
  if (probe) {
    if (!is_dyld_cache(base)) return nullptr;
    try {
      if (Header(base).is_subcache()) return nullptr;
    } catch (const IoError&) {
      return nullptr;
    }
  }
  try {
    return std::make_shared<CacheFs>(base, files);
  } catch (const IoError& e) {
    const std::string m = e.what();
    throw IoError(mach_exception(m) ? "ghidra.app.util.bin.format.macho.MachException: " + m : m);
  }
}

CacheFs::CacheFs(const ByteProvider& base, const SplitCache::Files& files) : base_(base), split_(base_, false, log_, files) {
  std::vector<Range> all_dylibs;
  for (const SplitCache::ImageRecord& rec : split_.image_records()) {
    const std::size_t i = rec.split_index;
    const std::int64_t offset = sub(rec.image->address, split_.header(i).base_address);
    Entry e{rec.image->path, i, {}, std::nullopt, {}};
    // getMacho(rec).parseSegments(): only the segments, read as Java's mount reads them.
    for (const macho::SegmentSpan& seg : macho::parse_segments(split_.provider(i), offset)) {
      const std::int64_t low = vm_address(seg.vmaddr);
      add_range(e.ranges, open_closed(low, add(low, static_cast<std::int64_t>(seg.vmsize))));
    }
    for (const Range& r : e.ranges) add_range(all_dylibs, r);
    entries_.push_back(std::move(e));
  }
  for (std::size_t i = 0; i < split_.size(); ++i) {
    const Header& h = split_.header(i);
    for (std::size_t j = 0; j < h.mappings.size(); ++j) {
      const MappingInfo& mi = h.mappings[j];
      std::optional<MappingInfo> msi;
      if (!h.mapping_and_slide_infos.empty()) {
        if (j >= h.mapping_and_slide_infos.size()) {
          throw Failure{"java.lang.IndexOutOfBoundsException: Index " + std::to_string(j) + " out of bounds for length " + std::to_string(h.mapping_and_slide_infos.size())};
        }
        msi = h.mapping_and_slide_infos[j];
      }
      const Range mapping = open_closed(mi.address, add(mi.address, mi.size));
      for (const Range& piece : subtract(mapping, all_dylibs)) {
        const std::string component = component_name(msi);
        Entry e{"/DYLD/" + split_.name(i) + "/" + component + "." + std::to_string(j) + ".0x" + hex(static_cast<std::uint64_t>(piece.first)) + "-0x" +
                    hex(static_cast<std::uint64_t>(piece.second)),
                i, {piece}, j, component};
        entries_.push_back(std::move(e));
      }
    }
  }
}

void CacheFs::fixups() {
  // DyldCacheExtractor.getSlideFixups: every slide info's, by file offset, the last one winning.
  std::map<std::pair<std::size_t, std::size_t>, std::unordered_map<std::int64_t, Fixup>> all;
  MessageLog unread;
  for (std::size_t i = 0; i < split_.size(); ++i) {
    const Header& h = split_.header(i);
    if (h.architecture == nullptr) throw Failure{"java.lang.NullPointerException: no architecture"};
    for (const SlideInfo& s : h.slide_infos) {
      const MappingInfo& mi = s.mapping;
      const MappingReader reader(split_.provider(i), mi.file_offset, mi.size, !h.architecture->big_endian);
      auto& map = all[{i, s.mapping_index}];
      for (const Fixup& f : slide_fixups(s, reader, h.architecture->is64 ? 8 : 4, unread)) map[add(mi.file_offset, f.offset)] = f;
    }
  }
  fixups_ = std::move(all);
}

std::vector<std::byte> CacheFs::slid(std::size_t i, std::size_t j, std::int64_t offset, std::int64_t length) {
  if (length < 0 || length > 0x7fffffff) throw Failure{"java.lang.IllegalArgumentException: unsupported length"};
  if (offset < 0) throw Failure{"java.lang.IllegalArgumentException: invalid index"};
  const MappingInfo& mi = split_.header(i).mappings[j];
  const ByteProvider& raw = split_.provider(i);
  // Every fixup was read from bytes the file has, so a read running past its end fails at the
  // first byte it lacks, as Java's does after allocating it all: fail there first.
  if (static_cast<std::uint64_t>(offset) + static_cast<std::uint64_t>(length) > raw.length()) {
    (void)raw.read(std::max(static_cast<std::uint64_t>(offset), raw.length()), 1);
  }
  const auto found = fixups_->find({i, j});
  const std::unordered_map<std::int64_t, Fixup>* map = found == fixups_->end() ? nullptr : &found->second;
  std::vector<std::byte> out(static_cast<std::size_t>(length));
  for (std::int64_t k = 0; k < length; ++k) {
    const std::int64_t index = offset + k;
    const Fixup* fixup = nullptr;
    std::int64_t aligned = 0;
    if (map != nullptr && mi.contains(static_cast<std::uint64_t>(index), false)) {
      aligned = index & ~3LL;
      if (const auto it = map->find(aligned); it != map->end()) {
        fixup = &it->second;
      } else {
        aligned = index & ~7LL;
        if (const auto it8 = map->find(aligned); it8 != map->end() && it8->second.size == 8) fixup = &it8->second;
      }
    }
    out[static_cast<std::size_t>(k)] = fixup != nullptr ? static_cast<std::byte>(static_cast<std::uint64_t>(fixup->value) >> ((index - aligned) * 8))
                                                        : raw.read(static_cast<std::uint64_t>(index), 1)[0];
  }
  return out;
}

std::vector<std::byte> CacheFs::extract(std::size_t index) {
  const Entry& e = entries_.at(index);
  if (!fixups_) fixups();
  if (!local_symbols_) {
    MessageLog unread;
    for (std::size_t i = 0; i < split_.size(); ++i) split_.header(i).parse_local_symbols(true, unread);
    local_symbols_ = true;
  }
  try {
    return e.mapping_index ? extract_mapping(e) : extract_dylib(e);
  } catch (const IoError& x) {
    if (!mach_exception(x.what())) throw;
    // The entry as the record prints it, Guava's range set in signed decimal.
    std::string ranges;
    for (const Range& r : e.ranges) ranges += (ranges.empty() ? "" : ", ") + std::string("(") + std::to_string(r.first) + ".." + std::to_string(r.second) + "]";
    const std::string mapping = e.mapping_index ? "DyldCacheMappingInfo" : "null";
    throw IoError("Invalid Mach-O header detected at: DyldCacheEntry[path=" + e.path + ", splitCacheIndex=" + std::to_string(e.split_index) + ", rangeSet=[" +
                  ranges + "], mappingInfo=" + mapping + ", mappingAndSlideInfo=" + (e.mapping_index ? "DyldCacheMappingAndSlideInfo" : "null") +
                  ", mappingIndex=" + (e.mapping_index ? std::to_string(*e.mapping_index) : std::string("-1")) + "]");
  }
}

std::vector<std::byte> CacheFs::extract_mapping(const Entry& e) {
  const std::string name = e.component + "." + std::to_string(e.split_index) + ".0";
  if (name.size() > 16) throw IoError("Segment name cannot exceed 16 bytes: " + name);
  const MappingInfo& mi = split_.header(e.split_index).mappings[*e.mapping_index];
  const Range range = e.ranges.front();
  const std::int64_t size = sub(range.second, range.first);
  const std::vector<std::byte> data = slid(e.split_index, *e.mapping_index, add(sub(range.first, mi.address), mi.file_offset), size);
  std::vector<std::byte> out(0x68 + data.size() + kFooter.size());
  put(out, 0x00, 0xfeedfacf, 4);
  put(out, 0x04, 0x100000c, 4);
  put(out, 0x08, 0x80000002, 4);
  put(out, 0x0c, 6, 4);
  put(out, 0x10, 1, 4);
  put(out, 0x14, 0x48, 4);
  put(out, 0x18, 0x42100085, 4);
  put(out, 0x20, 0x19, 4);
  put(out, 0x24, 0x48, 4);
  std::ranges::transform(name, out.begin() + 0x28, [](char c) { return static_cast<std::byte>(c); });
  put(out, 0x38, static_cast<std::uint64_t>(range.first), 8);
  put(out, 0x40, static_cast<std::uint64_t>(size), 8);
  put(out, 0x48, 0x68, 8);
  put(out, 0x50, static_cast<std::uint64_t>(size), 8);
  put(out, 0x58, static_cast<std::uint32_t>(mi.max_prot), 4);
  put(out, 0x5c, static_cast<std::uint32_t>(mi.max_prot), 4);  // initprot is maxprot too
  std::ranges::copy(data, out.begin() + 0x68);
  std::ranges::transform(kFooter, out.end() - static_cast<std::ptrdiff_t>(kFooter.size()), [](char c) { return static_cast<std::byte>(c); });
  return out;
}

std::vector<std::byte> CacheFs::extract_dylib(const Entry& e) {
  if (e.ranges.empty()) throw Failure{"java.util.NoSuchElementException"};
  const std::size_t index = e.split_index;
  const ByteProvider& provider = split_.provider(index);
  const std::int64_t dylib_offset = sub(e.ranges.front().first, split_.header(index).base_address);
  // The mapping holding an address: the first, by split index then mapping order.
  const auto mapping_of = [&](std::uint64_t vmaddr) -> std::optional<std::pair<std::size_t, std::size_t>> {
    for (std::size_t i = 0; i < split_.size(); ++i) {
      const auto& ms = split_.header(i).mappings;
      for (std::size_t j = 0; j < ms.size(); ++j) {
        if (ms[j].contains(vmaddr, true)) return std::pair{i, j};
      }
    }
    return std::nullopt;
  };
  macho::InCache in_cache{[&](std::uint64_t vmaddr) -> const ByteProvider* {
    const auto m = mapping_of(vmaddr);
    return m ? &split_.provider(m->first) : nullptr;
  }};
  const macho::MachHeader mh(provider, dylib_offset, nullptr, &in_cache);
  const bool wide = !mh.is32bit();
  const std::vector<const macho::LoadCommand*> segments = mh.segments();
  const auto named = [&](std::string_view name) -> const macho::LoadCommand* {
    const auto it = std::ranges::find_if(segments, [&](const macho::LoadCommand* s) { return s->segname == name; });
    return it == segments.end() ? nullptr : *it;
  };
  const macho::LoadCommand* text = named("__TEXT");
  const macho::LoadCommand* linkedit = named("__LINKEDIT");

  // getExtraSymbols: the .symbols file's local symbols for this dylib, by its __TEXT's offset,
  // asked for at each symbol table as __LINKEDIT is laid out. Strings are kept as getBytes(US_ASCII)
  // writes them.
  const auto extra_symbols = [&] {
    std::vector<macho::NList> extra;
    const LocalSymbolsInfo* info = split_.local_symbols();
    if (info == nullptr) return extra;
    if (text == nullptr) throw Failure{std::string(kNoText)};
    for (const NList& n : info->nlists_for(sub(vm_address(text->vmaddr), split_.header(0).base_address))) {
      if (!n.string) throw Failure{"ghidra.util.exception.AssertException: initString must be called first"};
      macho::NList m;
      m.strx = n.strx;
      m.type = static_cast<std::int8_t>(n.type);
      m.sect = static_cast<std::int8_t>(n.sect);
      m.desc = n.desc;
      m.value = static_cast<std::uint64_t>(n.value);
      m.is32bit = info->is32bit;
      m.string = ascii_bytes(*n.string);
      extra.push_back(std::move(m));
    }
    return extra;
  };
  const auto own_symbols = [](const macho::LoadCommand& c) {
    std::vector<macho::NList> out = c.symbols;
    for (macho::NList& n : out) n.string = ascii_raw(n.string);
    return out;
  };

  // Each segment's state as packing changes it.
  struct Seg {
    std::uint64_t fileoff = 0, filesize = 0, vmsize = 0;
    std::int64_t vmaddr = 0;
    std::optional<std::int64_t> start;
    std::int32_t adjustment = 0;
  };
  std::map<const macho::LoadCommand*, Seg> seg;
  for (const macho::LoadCommand* s : segments) seg[s] = {s->fileoff, s->filesize, s->vmsize, vm_address(s->vmaddr), std::nullopt, 0};
  // The symbol tables as addSymbols leaves them.
  struct Symtab {
    std::vector<macho::NList> symbols;
    std::uint32_t nsyms = 0, stroff = 0, strsize = 0;
  };
  std::map<const macho::LoadCommand*, Symtab> symtabs;
  const auto nlist_size = [](const std::vector<macho::NList>& list) -> std::int64_t {
    if (list.empty()) return 0;
    std::int32_t size = static_cast<std::int32_t>(list.size()) * list.front().size() + 1;
    for (const macho::NList& n : list) size += static_cast<std::int32_t>(n.string.size()) + 1;
    return size;
  };
  const auto data_offset = [&](const macho::LoadCommand& c) -> std::uint64_t { return c.kind == macho::LoadCommand::Kind::DyldInfo ? 0 : c.linker_data_offset(); };
  const auto data_size = [&](const macho::LoadCommand& c) -> std::int64_t {
    if (c.kind == macho::LoadCommand::Kind::Symtab) return nlist_size(symtabs[&c].symbols);
    return c.kind == macho::LoadCommand::Kind::DyldInfo ? 0 : static_cast<std::int64_t>(c.linker_data_size());
  };

  // Phase A: where each segment, and each __LINKEDIT piece, goes.
  std::int32_t packed_size = 0, packed_linkedit = 0;
  std::map<const macho::LoadCommand*, std::int32_t> pieces;
  for (const macho::LoadCommand* s : segments) {
    seg[s].start = packed_size;
    if (s == linkedit) {
      for (const macho::LoadCommand& c : mh.commands()) {
        if (c.kind == macho::LoadCommand::Kind::Symtab) {
          Symtab& t = symtabs[&c];
          t = {own_symbols(c), c.nsyms, c.stroff, c.strsize};
          const std::vector<macho::NList> extra = extra_symbols();
          if (!extra.empty()) {
            t.symbols.insert(t.symbols.end(), extra.begin(), extra.end());
            t.nsyms += static_cast<std::uint32_t>(extra.size());
            t.stroff += static_cast<std::uint32_t>(extra.size()) * static_cast<std::uint32_t>(extra.front().size());
            std::int32_t strsize = 0;
            for (const macho::NList& n : t.symbols) strsize += static_cast<std::int32_t>(n.string.size()) + 1;
            t.strsize = static_cast<std::uint32_t>(strsize);
          }
        }
        if (data_offset(c) == 0 || data_size(c) == 0) continue;
        pieces[&c] = packed_linkedit;
        packed_linkedit = static_cast<std::int32_t>(static_cast<std::uint32_t>(packed_linkedit) + static_cast<std::uint32_t>(data_size(c)));
      }
      packed_size = static_cast<std::int32_t>(static_cast<std::uint32_t>(packed_size) + static_cast<std::uint32_t>(packed_linkedit));
      seg[s].filesize = static_cast<std::uint64_t>(static_cast<std::int64_t>(packed_linkedit));
      seg[s].vmsize = seg[s].filesize;
    } else {
      packed_size = static_cast<std::int32_t>(static_cast<std::uint32_t>(packed_size) + static_cast<std::uint32_t>(s->filesize));
    }
    if (s == text && seg[s].fileoff == 0) {
      seg[s].fileoff = static_cast<std::uint64_t>(dylib_offset);
      seg[s].adjustment = static_cast<std::int32_t>(dylib_offset);
    }
  }
  packed_size = static_cast<std::int32_t>(static_cast<std::uint32_t>(packed_size) + kFooter.size());
  if (packed_size < 0) throw Failure{"java.lang.NegativeArraySizeException: " + std::to_string(packed_size)};
  std::vector<std::byte> packed(static_cast<std::size_t>(packed_size));
  const auto copy_at = [&](std::int64_t at, const std::vector<std::byte>& bytes) {
    arraycopy_check(at, bytes.size(), packed.size());
    std::ranges::copy(bytes, packed.begin() + at);
  };

  // Phase B: each segment's slid bytes; __LINKEDIT's pieces.
  for (const macho::LoadCommand* s : segments) {
    Seg& g = seg[s];
    std::int64_t size = static_cast<std::int64_t>(g.filesize);
    const auto where = mapping_of(static_cast<std::uint64_t>(g.vmaddr));
    if (!where) throw IoError("Failed to find provider for segment: " + s->segname);
    const auto [mi, mj] = *where;
    const auto length = static_cast<std::int64_t>(split_.provider(mi).length());
    if (add(static_cast<std::int64_t>(g.fileoff), size) > length) size = sub(length, static_cast<std::int64_t>(g.fileoff));  // "extends beyond end of file.  Truncating..."
    if (s == linkedit) {
      if (packed_linkedit < 0) throw Failure{"java.lang.NegativeArraySizeException: " + std::to_string(packed_linkedit)};
      std::vector<std::byte> out(static_cast<std::size_t>(packed_linkedit));
      for (const auto& [c, slot] : pieces) {
        std::vector<std::byte> piece;
        if (c->kind == macho::LoadCommand::Kind::Symtab && symtabs[c].nsyms > 0) {
          const std::vector<macho::NList>& list = symtabs[c].symbols;
          const int sz = list.front().size();
          piece.assign(static_cast<std::size_t>(nlist_size(list)), std::byte{0});
          const std::size_t base = static_cast<std::size_t>(sz) * list.size();
          std::size_t si = base + 1, ni = 0;
          for (const macho::NList& n : list) {
            // nlistToArray's bytes, then the string's, each arraycopied (a 32-bit Mach-O's own
            // nlists and a 64-bit cache's local ones don't fit the size the first gave).
            const bool little = mh.little_endian();
            arraycopy_check(static_cast<std::int64_t>(ni), static_cast<std::size_t>(n.size()), piece.size());
            put(piece, ni, static_cast<std::uint32_t>(si - base), 4, little);
            piece[ni + 4] = static_cast<std::byte>(n.type);
            piece[ni + 5] = static_cast<std::byte>(n.sect);
            put(piece, ni + 6, static_cast<std::uint16_t>(n.desc), 2, little);
            put(piece, ni + 8, n.is32bit ? static_cast<std::uint32_t>(n.value) : n.value, n.is32bit ? 4 : 8, little);
            const std::string& bytes = n.string;
            arraycopy_check(static_cast<std::int64_t>(si), bytes.size(), piece.size());
            std::ranges::transform(bytes, piece.begin() + static_cast<std::ptrdiff_t>(si), [](char ch) { return static_cast<std::byte>(ch); });
            ni += static_cast<std::size_t>(n.size());
            si += bytes.size() + 1;
          }
        } else {
          piece = slid(mi, mj, static_cast<std::int64_t>(data_offset(*c)), data_size(*c));
        }
        arraycopy_check(slot, piece.size(), out.size());
        std::ranges::copy(piece, out.begin() + slot);
      }
      if (wide) {
        // adjustLinkEditAddress; fixupSegment writes getVMaddress(), made canonical again.
        if (text == nullptr) throw Failure{std::string(kNoText)};
        g.vmaddr = vm_address(static_cast<std::uint64_t>(seg[text].vmaddr) << 4);
      }
      copy_at(*g.start, out);
    } else {
      copy_at(*g.start, slid(mi, mj, static_cast<std::int64_t>(g.fileoff), size));
    }
  }

  // fixupLoadCommands: the load commands' offsets made the packed file's, written little-endian.
  const BinaryReader original(provider, mh.little_endian());
  const auto packed_offset = [&](std::int64_t file_offset, const macho::LoadCommand* in) -> std::optional<std::int64_t> {
    const auto it = in == nullptr ? seg.end() : seg.find(in);
    if (it == seg.end() || !it->second.start) return std::nullopt;  // "Failed to convert Mach-O file offset to packed offset"
    return add(sub(file_offset, static_cast<std::int64_t>(it->second.fileoff)), *it->second.start);
  };
  // toBytes, then arraycopy to packed[(int) offset].
  const auto write = [&](std::int64_t offset, std::uint64_t value, int size) {
    const std::int32_t at = static_cast<std::int32_t>(offset);
    arraycopy_check(at, static_cast<std::size_t>(size), packed.size());
    put(packed, static_cast<std::size_t>(at), value, size);
  };
  const auto set = [&](std::int64_t field, std::uint64_t value, int size) {
    if (const auto at = packed_offset(field, text)) write(*at, value, size);
  };
  const auto fixup = [&](std::int64_t field, std::int64_t adjustment, int size, const macho::LoadCommand* in) -> std::int64_t {
    std::int64_t v = static_cast<std::int64_t>(original.value(static_cast<std::uint64_t>(field), size));
    std::int64_t ret = v;
    v = add(v, adjustment);
    if (const auto moved = packed_offset(v, in)) {
      ret = *moved;
      if (const auto at = packed_offset(field, text)) write(*at, static_cast<std::uint64_t>(ret), size);
    }
    return ret;
  };
  const auto linkedit_adjustment = [&](const macho::LoadCommand& c) -> std::int64_t {
    const auto slot = pieces.find(&c);
    return sub(slot == pieces.end() ? 0 : slot->second, sub(static_cast<std::int64_t>(data_offset(c)), static_cast<std::int64_t>(seg[linkedit].fileoff)));
  };
  for (const macho::LoadCommand& c : mh.commands()) {
    const std::int64_t cs = c.start;
    switch (c.kind) {
      case macho::LoadCommand::Kind::Segment: {
        const Seg& g = seg[&c];
        const int w = wide ? 8 : 4;
        set(cs + 0x18, static_cast<std::uint64_t>(g.vmaddr), w);
        set(cs + (wide ? 0x20 : 0x1c), g.vmsize, w);
        (void)fixup(cs + (wide ? 0x28 : 0x20), g.adjustment, w, &c);
        set(cs + (wide ? 0x30 : 0x24), g.filesize, w);
        std::int64_t p = cs + (wide ? 0x48 : 0x38);
        for (const macho::Section& s : c.sections) {
          if (s.offset > 0 && static_cast<std::int64_t>(s.size) > 0) (void)fixup(p + (wide ? 0x30 : 0x28), g.adjustment, 4, &c);
          if (s.reloff > 0) (void)fixup(p + (wide ? 0x38 : 0x30), g.adjustment, 4, &c);
          p += wide ? 0x50 : 0x44;
        }
        break;
      }
      case macho::LoadCommand::Kind::Symtab: {
        if (c.symoff == 0) break;
        if (!symtabs.contains(&c)) symtabs[&c] = {own_symbols(c), c.nsyms, c.stroff, c.strsize};
        const Symtab& t = symtabs[&c];
        const std::int64_t out = fixup(cs + 0x8, linkedit_adjustment(c), 4, linkedit);
        set(cs + 0xc, t.nsyms, 4);
        if (t.stroff > 0) {
          if (t.nsyms > 0) {
            set(cs + 0x10, static_cast<std::uint64_t>(out + static_cast<std::int64_t>(t.nsyms) * t.symbols.front().size()), 4);
            set(cs + 0x14, t.strsize, 4);
          } else {
            set(cs + 0x10, static_cast<std::uint64_t>(out), 4);
            set(cs + 0x14, 0, 4);
          }
        }
        break;
      }
      case macho::LoadCommand::Kind::Dysymtab: {
        const std::int64_t adjustment = linkedit_adjustment(c);
        if (c.tocoff > 0) set(cs + 0x20, 0, 8);
        if (c.modtaboff > 0) set(cs + 0x28, 0, 8);
        if (c.extrefsymoff > 0) set(cs + 0x30, 0, 8);
        if (c.indirectsymoff > 0) (void)fixup(cs + 0x38, adjustment, 4, linkedit);
        if (c.extreloff > 0) set(cs + 0x40, 0, 8);
        if (c.locreloff > 0) set(cs + 0x48, 0, 8);
        break;
      }
      case macho::LoadCommand::Kind::DyldInfo: {
        if (c.rebase_off > 0) set(cs + 0x08, 0, 8);
        if (c.bind_off > 0) set(cs + 0x10, 0, 8);
        if (c.weak_bind_off > 0) set(cs + 0x18, 0, 8);
        if (c.lazy_bind_off > 0) set(cs + 0x20, 0, 8);
        if (c.export_off > 0) set(cs + 0x28, 0, 8);
        break;
      }
      case macho::LoadCommand::Kind::LinkEditData:
      case macho::LoadCommand::Kind::FunctionStarts:
      case macho::LoadCommand::Kind::DataInCode:
      case macho::LoadCommand::Kind::ExportsTrie:
      case macho::LoadCommand::Kind::CodeSignature:
      case macho::LoadCommand::Kind::ChainedFixups:
        if (c.dataoff > 0) (void)fixup(cs + 0x8, linkedit_adjustment(c), 4, linkedit);
        break;
      case macho::LoadCommand::Kind::Corrupt:
        throw IoError("Error fixing corrupt " + macho::load_command_name(c.cmd) + " at 0x" + hex(static_cast<std::uint64_t>(cs)));
      default: break;
    }
  }
  std::ranges::transform(kFooter, packed.end() - static_cast<std::ptrdiff_t>(kFooter.size()), [](char ch) { return static_cast<std::byte>(ch); });
  return packed;
}

}  // namespace geryon::loaders::dyld
