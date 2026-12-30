// What loaders write that nothing else does: relocation records, blocks turned initialized,
// address-set property maps, external library names.

#include <algorithm>
#include <limits>

#include "geryon/edit/editor.hh"
#include "geryon/program/symbols.hh"
#include "range_map.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;
using program::MemoryBlock;
using program::SubBlock;

namespace {

constexpr std::string_view kRelocations = "Relocations", kBlocks = "Memory Blocks", kSubBlocks = "Sub Memory Blocks";
constexpr std::int64_t kGigabyte = 1LL << 30;  // Memory.GBYTE
// RelocationDBAdapter's flags: the status in the low bits, the byte length above.
constexpr int kStatusMask = 0x7, kLengthShift = 3, kLengthMax = 0x1f;

/// BinaryCodedField(long[]): type 5, a null flag (-1 for null), then big-endian longs.
db::Value long_array_value(const std::optional<std::vector<std::int64_t>>& values) {
  std::string bytes = {'\x05', values ? '\x00' : '\xff'};
  if (values) {
    for (const std::int64_t v : *values) {
      for (int shift = 56; shift >= 0; shift -= 8) bytes.push_back(static_cast<char>((static_cast<std::uint64_t>(v) >> shift) & 0xff));
    }
  }
  return binary_value(std::move(bytes));
}

}  // namespace

Result<void> Editor::add_relocation(Address at, int status, int type, const std::optional<std::vector<std::int64_t>>& values, int length,
                                    const std::optional<std::string>& symbol, const std::optional<std::vector<std::byte>>& bytes) {
  if (length < 0 || length > kLengthMax) return fail(Errc::InvalidArgument, "unsupport byte-length: " + std::to_string(length));
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto id = writer_->next_key(kRelocations);
  if (!id) return std::unexpected(id.error());
  Record r;
  r.key = long_value(*id);
  r.values = {long_value(*key), byte_value((status & kStatusMask) | (length << kLengthShift)), int_value(type), long_array_value(values),
              bytes ? binary_value(std::string(reinterpret_cast<const char*>(bytes->data()), bytes->size())) : null_of(FieldKind::Binary),
              symbol ? string_value(*symbol) : null_of(FieldKind::String)};
  return writer_->put(kRelocations, r);
}

Result<void> Editor::convert_to_initialized(Address start, std::uint8_t fill) {
  const MemoryBlock* block = program_->block_at(start);
  if (block == nullptr || block->start != start) return fail(Errc::NotFound, "no memory block at " + program::ghidra_address_string(start));
  if (block->initialized()) return fail(Errc::InvalidArgument, "Only an Uninitialized Block may be converted to an Initialized Block");
  if (block->mapped()) return fail(Errc::InvalidArgument, "Block is of a type that cannot be initialized");
  // MemoryBlockDB.initializeBlock: its sub-blocks give way to buffers of the value, a gigabyte each.
  for (const SubBlock& sub : block->subs) {
    if (auto r = writer_->erase(kSubBlocks, long_value(sub.id)); !r) return std::unexpected(r.error());
  }
  for (std::int64_t offset = 0; offset < static_cast<std::int64_t>(block->length);) {
    const std::int64_t size = std::min<std::int64_t>(static_cast<std::int64_t>(block->length) - offset, kGigabyte);
    auto buffer = writer_->create_chained(static_cast<int>(size));
    if (!buffer) return std::unexpected(buffer.error());
    if (fill != 0) {
      std::vector<std::byte> run(1U << 20, static_cast<std::byte>(fill));
      for (std::int64_t done = 0; done < size;) {
        const auto n = static_cast<std::size_t>(std::min<std::int64_t>(size - done, static_cast<std::int64_t>(run.size())));
        if (auto w = writer_->write_chained(*buffer, static_cast<int>(done), std::span(run).first(n)); !w) return w;
        done += static_cast<std::int64_t>(n);
      }
    }
    auto sub = writer_->next_key(kSubBlocks);
    if (!sub) return std::unexpected(sub.error());
    Record r;
    r.key = long_value(*sub);
    r.values = {long_value(block->id), byte_value(SubBlock::Buffer), long_value(size), long_value(offset), int_value(*buffer), long_value(0)};
    if (auto w = writer_->put(kSubBlocks, r); !w) return w;
    offset += size;
  }
  return {};
}

Result<void> Editor::set_block_flags(Address start, std::uint8_t flags) {
  auto key = address_key(start);
  if (!key) return std::unexpected(key.error());
  std::optional<Record> found;
  auto scanned = writer_->scan(kBlocks, [&](const Record& r) {
    if (r.values[4].integer != *key) return true;
    found = r;
    return false;
  });
  if (!scanned) return scanned;
  if (!found) return fail(Errc::NotFound, "no memory block at " + program::ghidra_address_string(start));
  found->values[3] = byte_value(flags);
  return writer_->put(kBlocks, *found);
}

Result<void> Editor::split_block_at(Address at) {
  const MemoryBlock* block = program_->block_at(at);
  if (block == nullptr) return fail(Errc::InvalidArgument, "Block must contain split address");
  return split_block(*block, at);
}

Result<void> Editor::add_to_address_set_map(std::string_view map, Address first, Address last) {
  // AddressSetPropertyMapDB: a range map of booleans, indexed, made on first use.
  RangeMap ranges(*writer_, *program_, "AddressSet - " + std::string(map), FieldKind::Boolean, true, [this](Address a) { return address_key(a); });
  return ranges.paint(first, last, boolean_value(true));
}

Result<std::int64_t> Editor::add_external_library(std::string_view name, const std::optional<std::string>& path, int source) {
  // ExternalManagerDB.setExternalPath: UNKNOWN takes no path; a library that exists keeps its source.
  std::vector<Record> libraries;
  std::optional<Record> found;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (static_cast<int>(r.values[kType].integer) != library_type_) return true;
    libraries.push_back(r);
    if (symbol_name(r) == name) found = r;
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  const bool unknown = name == "<EXTERNAL>";
  if (!found) {
    // SymbolManager.createLibrarySymbol: next in order, UNKNOWN first.
    auto made = new_symbol(name, 0, kNoAddress, library_type_, false, source);
    if (!made) return std::unexpected(made.error());
    std::ranges::stable_sort(libraries, {}, [](const Record& r) { return r.values[kLibraryOrdinal].integer; });
    const auto ordinal = unknown ? 0 : static_cast<int>(libraries.size());
    made->values[kLibraryOrdinal] = int_value(ordinal);
    if (!unknown && path) made->values[kLibraryPath] = string_value(*path);
    if (auto r = write_symbol(*made); !r) return std::unexpected(r.error());
    if (unknown) {
      int next = 1;
      for (Record& library : libraries) {
        library.values[kLibraryOrdinal] = int_value(next++);
        if (auto r = write_symbol(library); !r) return std::unexpected(r.error());
      }
    }
    // symbolAdded: its label history, at no address.
    if (auto r = add_label_history(kNoAddress, kHistoryAdd, name); !r) return std::unexpected(r.error());
    return made->key.integer;
  }
  if (!unknown) {
    const db::Value wanted = path ? string_value(*path) : null_of(FieldKind::String);
    const db::Value& old = found->values[kLibraryPath];
    if (old.null != wanted.null || old.bytes != wanted.bytes) {
      found->values[kLibraryPath] = wanted;
      if (auto r = write_symbol(*found); !r) return std::unexpected(r.error());
    }
  }
  return found->key.integer;
}

// LibrarySymbol.setOrdinal: the library moved to that place in the search order
// (SymbolManager.adjustLibraryOrdinals), the others renumbered after it; <EXTERNAL> keeps place 0.
Result<void> Editor::set_library_ordinal(std::string_view name, int ordinal) {
  if (name == "<EXTERNAL>") return {};  // "Ignoring external library ordinal assignment"
  if (ordinal < 0) return fail(Errc::InvalidArgument, "Non-negative ordinal is required");
  std::vector<Record> libraries;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (static_cast<int>(r.values[kType].integer) == library_type_) libraries.push_back(r);
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  const auto stored = [](const Record& r) { return r.values[kLibraryOrdinal].null ? std::int64_t{-1} : r.values[kLibraryOrdinal].integer; };
  // getLibrarySymbolList: LibrarySymbol.compareTo, by stored ordinal and then id.
  std::ranges::sort(libraries, [&](const Record& a, const Record& b) { return std::pair{stored(a), a.key.integer} < std::pair{stored(b), b.key.integer}; });
  const auto it = std::ranges::find_if(libraries, [&](const Record& r) { return symbol_name(r) == name; });
  if (it == libraries.end()) return {};  // setLibraryOrdinal's -1: nothing to move
  if (ordinal == 0 && symbol_name(libraries.front()) == "<EXTERNAL>" && stored(libraries.front()) == 0) return {};
  const int last = static_cast<int>(libraries.size()) - 1;
  const int wanted = std::min(ordinal, last);
  // getOrdinal: as stored, else its place in the list.
  const int old = stored(*it) >= 0 ? static_cast<int>(stored(*it)) : static_cast<int>(it - libraries.begin());
  if (old == wanted) return {};
  if (old > last || libraries[static_cast<std::size_t>(old)].key.integer != it->key.integer) {
    return fail(Errc::Internal, "Library symbol ordinal mismatch with ordered list");
  }
  Record moving = libraries[static_cast<std::size_t>(old)];
  libraries.erase(libraries.begin() + old);
  libraries.insert(libraries.begin() + wanted, std::move(moving));
  // assignLibraryOrdinals: each its place, written where it changed.
  for (int i = 0; i <= last; ++i) {
    Record& r = libraries[static_cast<std::size_t>(i)];
    if (stored(r) == i) continue;
    r.values[kLibraryOrdinal] = int_value(i);
    if (auto w = write_symbol(r); !w) return w;
  }
  return {};
}

// ExternalManager.removeExternalLibrary (Delete External Program Name): a library with nothing in
// it goes; one that holds locations stays, refused; none of that name is nothing to do.
Result<void> Editor::remove_external_library(std::string_view name) {
  std::optional<std::int64_t> library;
  auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
    if (static_cast<int>(r.values[kType].integer) != library_type_ || symbol_name(r) != name) return true;
    library = r.key.integer;
    return false;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (!library) return {};
  bool holds = false;
  auto children = writer_->scan(kSymbols, [&](const Record& r) {
    holds = r.values[kParent].integer == *library;
    return !holds;
  });
  if (!children) return std::unexpected(children.error());
  if (holds) return fail(Errc::InvalidArgument, "The library " + std::string(name) + " can't be deleted: it contains external locations");
  auto removed = remove_symbol(*library);
  if (!removed) return std::unexpected(removed.error());
  return {};
}

// Expand Block Up and Down (ExpandBlockModel's ExpandBlockCmd): a block like it
// (Memory.createBlock(block, name + ".exp", …): its kind, initialized as zeros or not, its flags)
// over what it grows by, then the two joined, the name kept. A default block only, as the Memory
// Map enables them; an overlay's isn't grown here.
Result<Editor::Expansion> Editor::expand_block(Address at, std::optional<Address> start, std::optional<Address> end) {
  const program::MemoryBlock* block = program_->block_at(at);
  if (block == nullptr) return fail(Errc::NotFound, "no memory block at " + program::ghidra_address_string(at));
  if (block->mapped()) return fail(Errc::InvalidArgument, "Only a default block can be expanded, not " + block->name);
  if (block->start.space->is_overlay()) return fail(Errc::Unsupported, "An overlay's block isn't expanded: " + block->name);
  const std::string name = block->name;
  const Address first = block->start, last = block->end();
  const std::uint8_t flags = block->flags;
  const bool initialized = block->initialized();
  Address from{};
  std::uint64_t length = 0;
  if (start) {
    if (start->space != first.space || start->offset >= first.offset) return fail(Errc::InvalidArgument, "Start must be less than " + program::ghidra_address_string(first));
    from = *start;
    length = first.offset - start->offset;
  } else if (end) {
    if (end->space != last.space || end->offset <= last.offset) return fail(Errc::InvalidArgument, "End must be greater than " + program::ghidra_address_string(last));
    from = Address{last.space, last.offset + 1};
    length = end->offset - last.offset;
  } else {
    return fail(Errc::InvalidArgument, "expanding needs a new start or a new end");
  }
  // isValidLength: the whole of it within an int.
  if (block->length + length > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) return fail(Errc::InvalidArgument, "Expanded block is too large");
  const std::string grown = name + ".exp";
  if (auto r = create_block(grown, from, length, initialized ? std::optional<std::uint8_t>(0) : std::nullopt); !r) return std::unexpected(r.error());
  if (auto r = set_block_flags(from, flags); !r) return std::unexpected(r.error());
  return Expansion{first, from, name, start.has_value()};
}

// The second half, once the new block is known: Memory.join, and the name put back (the block
// joined is named for the lower of the two).
Result<void> Editor::join_expansion(const Expansion& x) {
  if (auto r = join_blocks_at(x.block, x.added); !r) return r;
  const Address joined = x.up ? x.added : x.block;
  const program::MemoryBlock* now = program_->block_at(joined);
  if (now != nullptr && now->name != x.name) return set_block_at(joined, x.name, std::nullopt, std::nullopt, std::nullopt);
  return {};
}

// ProgramDB.renameOverlaySpace: the Overlay Spaces row and the address map's segments of it
// renamed, and the space with them, which every address of it points at.
Result<void> Editor::rename_overlay_space(std::string_view old_name, std::string_view new_name) {
  const program::AddressSpace* space = program_->addresses().find(old_name);
  if (space == nullptr || !space->is_overlay()) return fail(Errc::NotFound, "Overlay " + std::string(old_name) + " not found");
  // checkValidOverlaySpaceName.
  if (new_name.empty() || std::ranges::any_of(new_name, [](char c) { return c == ':' || static_cast<unsigned char>(c) <= 0x20; })) {
    return fail(Errc::InvalidArgument, "Invalid overlay space name: " + std::string(new_name));
  }
  if (program_->addresses().find(new_name) != nullptr) return fail(Errc::InvalidArgument, "Duplicate address space name: " + std::string(new_name));
  constexpr std::string_view kOverlays = "Overlay Spaces";
  if (writer_->find_table(kOverlays) == nullptr) return {};
  std::vector<Record> rows, segments;
  auto scanned = writer_->scan(kOverlays, [&](const Record& r) {
    rows.push_back(r);
    return true;
  });
  if (!scanned) return scanned;
  bool renamed = false;
  for (Record& r : rows) {
    if (r.values[0].bytes != old_name) continue;
    r.values[0] = string_value(new_name);
    if (auto w = writer_->put(kOverlays, r); !w) return w;
    renamed = true;
    break;
  }
  if (!renamed) return {};
  // AddressMapDBAdapterV1.renameOverlaySpace: the segments of it that aren't deleted.
  if (writer_->find_table(kAddressMap) != nullptr) {
    auto map = writer_->scan(kAddressMap, [&](const Record& r) {
      if (r.values[0].bytes == old_name && r.values[2].integer == 0) segments.push_back(r);
      return true;
    });
    if (!map) return map;
    for (Record& r : segments) {
      r.values[0] = string_value(new_name);
      if (auto w = writer_->put(kAddressMap, r); !w) return w;
    }
  }
  std::vector<std::pair<std::int64_t, std::string>> overlays;
  for (const Record& r : rows) overlays.emplace_back(r.key.integer, std::string(r.values[0].bytes.begin(), r.values[0].bytes.end()));
  program_->addresses().match_overlays(overlays);
  return {};
}

}  // namespace geryon::edit
