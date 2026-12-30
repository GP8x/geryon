#include <algorithm>
#include <array>
#include <cstring>
#include <set>

#include "geryon/db/layout.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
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

constexpr std::string_view kBlocks = "Memory Blocks", kSubBlocks = "Sub Memory Blocks", kBytes = "Memory Bytes";
constexpr std::size_t kBlockName = 0, kBlockComment = 1, kBlockSource = 2, kBlockFlags = 3, kBlockStart = 4, kBlockLength = 5, kBlockSegment = 6;
constexpr std::size_t kSubParent = 0, kSubType = 1, kSubLength = 2, kSubStart = 3, kSubInt = 4, kSubLong = 5;
constexpr std::int64_t kGigabyte = 1LL << 30;  // Memory.GBYTE

constexpr std::int64_t kRootModule = 0;  // ModuleManager.ROOT_MODULE_ID
constexpr int kModuleChildCount = 2;
constexpr int kLinkParent = 0, kLinkChild = 1, kLinkOrder = 2;

std::string fragments_of(std::int64_t tree) { return "Fragment Table" + std::to_string(tree); }
std::string modules_of(std::int64_t tree) { return "Module Table" + std::to_string(tree); }
std::string links_of(std::int64_t tree) { return "Parent/Child Relationships" + std::to_string(tree); }

// ModuleDB.updateChildCount: what's there now.
Result<std::int64_t> change_child_count(db::Writer& writer, std::int64_t tree, std::int64_t module, int change) {
  auto row = writer.get(modules_of(tree), long_value(module));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "a program tree without its module");
  Record r = **row;
  const std::int64_t count = r.values[kModuleChildCount].integer + change;
  r.values[kModuleChildCount] = int_value(static_cast<int>(count));
  if (auto w = writer.put(modules_of(tree), r); !w) return std::unexpected(w.error());
  return count;
}

// ModuleDB.createFragment, under a module (the root by default).
Result<std::int64_t> create_fragment(db::Writer& writer, std::int64_t tree, const std::string& name, std::int64_t parent = kRootModule) {
  const std::string fragments = fragments_of(tree), links = links_of(tree);
  auto id = writer.next_key(fragments);
  if (!id) return std::unexpected(id.error());
  const std::int64_t key = std::max<std::int64_t>(*id, 1);  // FragmentDBAdapterV0: 0 can't be negated
  Record fragment;
  fragment.key = long_value(key);
  fragment.values = {string_value(name), null_of(db::FieldKind::String)};
  if (auto w = writer.put(fragments, fragment); !w) return std::unexpected(w.error());
  auto count = change_child_count(writer, tree, parent, 1);
  if (!count) return std::unexpected(count.error());
  auto link = writer.next_key(links);
  if (!link) return std::unexpected(link.error());
  Record pc;
  pc.key = long_value(*link);
  pc.values = {long_value(parent), long_value(-key), int_value(static_cast<int>(*count) - 1)};
  if (auto w = writer.put(links, pc); !w) return std::unexpected(w.error());
  return key;
}

// ModuleDB.resetChildOrder.
Result<void> reset_child_order(db::Writer& writer, std::int64_t tree, std::int64_t module) {
  const std::string links = links_of(tree);
  auto keys = writer.keys_where(links, kLinkParent, long_value(module));
  if (!keys) return std::unexpected(keys.error());
  std::vector<Record> children;
  for (const db::Value& key : *keys) {
    auto row = writer.get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value()) children.push_back(**row);
  }
  std::ranges::stable_sort(children, {}, [](const Record& r) { return r.values[kLinkOrder].integer; });
  for (std::size_t i = 0; i < children.size(); ++i) {
    if (children[i].values[kLinkOrder].integer == static_cast<std::int64_t>(i)) continue;
    children[i].values[kLinkOrder] = int_value(static_cast<int>(i));
    if (auto w = writer.put(links, children[i]); !w) return w;
  }
  return {};
}

// ModuleManager.removeFragment: out of each of its parents, then gone.
Result<void> delete_fragment(db::Writer& writer, std::int64_t tree, std::int64_t fragment) {
  const std::string links = links_of(tree);
  auto keys = writer.keys_where(links, kLinkChild, long_value(-fragment));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto row = writer.get(links, key);
    if (!row) return std::unexpected(row.error());
    if (!row->has_value()) continue;
    const std::int64_t parent = (**row).values[kLinkParent].integer;
    auto gone = writer.erase(links, key);
    if (!gone) return std::unexpected(gone.error());
    if (auto count = change_child_count(writer, tree, parent, -1); !count) return std::unexpected(count.error());
    if (auto r = reset_child_order(writer, tree, parent); !r) return r;
  }
  auto gone = writer.erase(fragments_of(tree), long_value(fragment));
  if (!gone) return std::unexpected(gone.error());
  return {};
}

}  // namespace

const MemoryBlock* Editor::block_named(std::string_view name) const {
  for (const MemoryBlock& b : program_->blocks()) {
    if (b.name == name) return &b;
  }
  return nullptr;
}

// MemoryBlockDB.setName, setComment and the permissions.
Result<void> Editor::set_block(std::string_view name, const std::optional<std::string>& new_name, const std::optional<std::string>& comment, std::optional<std::uint8_t> flags,
                              const std::optional<std::string>& source) {
  const MemoryBlock* block = block_named(name);
  if (block == nullptr) return fail(Errc::NotFound, "no memory block " + std::string(name));
  return set_block_record(*block, new_name, comment, flags, source);
}

Result<void> Editor::set_block_at(Address start, const std::optional<std::string>& new_name, const std::optional<std::string>& comment, std::optional<std::uint8_t> flags,
                                 const std::optional<std::string>& source) {
  const MemoryBlock* block = program_->block_at(start);
  if (block == nullptr || block->start != start) return fail(Errc::NotFound, "no memory block starts at " + program::ghidra_address_string(start));
  return set_block_record(*block, new_name, comment, flags, source);
}

Result<void> Editor::set_block_record(const MemoryBlock& block, const std::optional<std::string>& new_name, const std::optional<std::string>& comment,
                                     std::optional<std::uint8_t> flags, const std::optional<std::string>& source) {
  const std::string name = block.name;
  auto row = writer_->get(kBlocks, long_value(block.id));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no memory block " + name);
  Record r = **row;
  if (new_name) {
    if (auto ok = check_block_name(*new_name); !ok) return ok;
    r.values[kBlockName] = string_value(*new_name);
  }
  if (comment) r.values[kBlockComment] = comment->empty() ? null_of(FieldKind::String) : string_value(*comment);
  if (flags) r.values[kBlockFlags] = byte_value(*flags);
  if (source) r.values[kBlockSource] = string_value(*source);
  return writer_->put(kBlocks, r);
}

// checkBlockName.
Result<void> Editor::check_block_name(std::string_view name) const {
  const bool valid = !name.empty() && name.size() <= 250 && std::ranges::none_of(name, [](char c) { return static_cast<unsigned char>(c) < 0x20; });
  if (!valid) return fail(Errc::InvalidArgument, "Invalid block name: " + std::string(name));
  return {};
}

// MemoryMapDBAdapterV3.updateAddressMapForAllAddresses: AddressMapDB.createBaseSegments over the
// new block's range, before its record. The segments are made with getNewAddress, which in an
// overlay gives the overlaid space's address for an offset outside the overlay's blocks so far:
// a new overlay's first block makes its base space's segment (OTHER's, for the non-loaded
// sections) before its own.
Result<void> Editor::note_block_range(Address first, Address last) {
  constexpr std::uint64_t kBaseMask = 0xFFFFFFFF00000000ULL;
  const auto segment_address = [&](Address a) -> Address {
    if (!a.space->is_overlay()) return a;
    const std::uint64_t base = a.offset & kBaseMask;
    for (const MemoryBlock& b : program_->blocks()) {
      if (b.start.space == a.space && b.start.offset <= base && base <= b.end().offset) return a;
    }
    return Address{a.space->overlay_base, a.offset};
  };
  if (auto r = address_key(segment_address(first)); !r) return std::unexpected(r.error());
  if (auto r = address_key(segment_address(last)); !r) return std::unexpected(r.error());
  return {};
}

// checkRange.
Result<void> Editor::check_block_range(Address start, std::uint64_t length, const MemoryBlock* except) const {
  if (length == 0) return fail(Errc::InvalidArgument, "A block has to have some length");
  if (start.space->max_offset() - start.offset < length - 1) return fail(Errc::InvalidArgument, "Block extends beyond the end of its address space");
  const std::uint64_t last = start.offset + length - 1;
  for (const MemoryBlock& b : program_->blocks()) {
    if (&b == except || b.start.space != start.space) continue;
    if (b.start.offset <= last && start.offset <= b.end().offset) {
      return fail(Errc::InvalidArgument, "Part of range (" + program::ghidra_address_string(start) + ", " + program::ghidra_address_string(Address{start.space, last}) + ") already exists in memory.");
    }
  }
  return {};
}

// MemoryMapDBAdapterV3.getSegment: a block in a segmented space keeps its start address's
// segment, which for an address given flat is the default one. An overlay's addresses aren't
// SegmentedAddresses: 0.
std::int32_t Editor::new_block_segment(Address start) {
  return start.space->segmented && !start.space->is_overlay() ? static_cast<std::int32_t>(program::default_segment(*start.space, start.offset)) : 0;
}

Result<void> Editor::set_block_segment(Address start, std::uint32_t segment) {
  if (!start.space->segmented || start.space->is_overlay()) return fail(Errc::InvalidArgument, "No segmented block at " + program::ghidra_address_string(start));
  if (segment > 0xffff || program::segment_within(*start.space, start.offset, segment) != segment) {
    return fail(Errc::InvalidArgument, "Segment " + std::to_string(segment) + " doesn't hold " + program::ghidra_address_string(start));
  }
  // The block may be this step's, which the program doesn't show yet: look in the table.
  auto key = address_key(start);
  if (!key) return std::unexpected(key.error());
  std::optional<Record> found;
  auto scanned = writer_->scan(kBlocks, [&](const Record& r) {
    if (r.values[kBlockStart].integer != *key) return true;
    found = r;
    return false;
  });
  if (!scanned) return scanned;
  if (!found) return fail(Errc::NotFound, "no memory block at " + program::ghidra_address_string(start));
  found->values[kBlockSegment] = int_value(static_cast<std::int32_t>(segment));
  return writer_->put(kBlocks, *found);
}

// MemoryMapDB.createInitializedBlock and createUninitializedBlock, and the block's fragment in
// each tree (TreeManager.addMemoryBlock).
Result<void> Editor::create_block(std::string_view name, Address given, std::uint64_t length, std::optional<std::uint8_t> fill, bool overlay) {
  if (auto r = check_block_name(name); !r) return r;
  Address start = given;
  if (overlay && !start.space->is_overlay()) {
    auto space = create_overlay_space(name, start, length);
    if (!space) return std::unexpected(space.error());
    start = *space;
  } else if (auto r = check_block_range(start, length, nullptr); !r) {
    return r;
  }
  constexpr std::uint8_t kRead = 4;
  if (auto r = note_block_range(start, Address{start.space, start.offset + length - 1}); !r) return r;
  auto id = writer_->next_key(kBlocks);
  if (!id) return std::unexpected(id.error());
  auto key = address_key(start);
  if (!key) return std::unexpected(key.error());
  Record block;
  block.key = long_value(*id);
  block.values = {string_value(name), null_of(FieldKind::String), null_of(FieldKind::String), byte_value(kRead), long_value(*key), long_value(static_cast<std::int64_t>(length)), int_value(new_block_segment(start))};
  if (auto w = writer_->put(kBlocks, block); !w) return w;
  const auto add_sub = [&](std::int64_t offset, std::int64_t size, int type, int int_data, std::int64_t long_data) -> Result<void> {
    auto sub = writer_->next_key(kSubBlocks);
    if (!sub) return std::unexpected(sub.error());
    Record r;
    r.key = long_value(*sub);
    r.values = {long_value(*id), byte_value(type), long_value(size), long_value(offset), int_value(int_data), long_value(long_data)};
    return writer_->put(kSubBlocks, r);
  };
  if (!fill) {
    if (auto r = add_sub(0, static_cast<std::int64_t>(length), SubBlock::Uninitialized, 0, 0); !r) return r;
  } else {
    std::int64_t offset = 0;
    auto left = static_cast<std::int64_t>(length);
    while (left > 0) {
      const std::int64_t size = std::min(left, kGigabyte);
      auto buffer = writer_->create_chained(static_cast<int>(size));
      if (!buffer) return std::unexpected(buffer.error());
      if (*fill != 0) {
        std::vector<std::byte> run(1U << 20, static_cast<std::byte>(*fill));
        for (std::int64_t done = 0; done < size;) {
          const auto n = static_cast<std::size_t>(std::min<std::int64_t>(size - done, static_cast<std::int64_t>(run.size())));
          if (auto w = writer_->write_chained(*buffer, static_cast<int>(done), std::span(run).first(n)); !w) return w;
          done += static_cast<std::int64_t>(n);
        }
      }
      if (auto r = add_sub(offset, size, SubBlock::Buffer, *buffer, 0); !r) return r;
      offset += size;
      left -= size;
    }
  }
  return add_block_to_trees(name, start, Address{start.space, start.offset + length - 1});
}

namespace {

/// BinaryCodedField(int[]): type 4, a null flag, then big-endian ints.
db::Value int_array_value(const std::vector<int>& ids) {
  std::string bytes = {'\x04', '\x00'};
  for (const int id : ids) {
    for (int shift = 24; shift >= 0; shift -= 8) bytes.push_back(static_cast<char>((static_cast<std::uint32_t>(id) >> shift) & 0xff));
  }
  return binary_value(std::move(bytes));
}

}  // namespace

Result<std::int64_t> Editor::create_file_bytes(std::string_view name, std::int64_t file_offset, std::span<const std::byte> bytes) {
  constexpr std::string_view kFileBytes = "File Bytes";
  constexpr std::size_t kMaxBuffer = 1'000'000'000;  // FileBytesAdapter.MAX_BUF_SIZE, which reading assumes
  if (bytes.empty()) return fail(Errc::InvalidArgument, "file bytes need some bytes");
  std::vector<int> original, layered;
  for (std::size_t done = 0; done < bytes.size();) {
    const std::size_t size = std::min(kMaxBuffer, bytes.size() - done);
    const auto part = bytes.subspan(done, size);
    auto buffer = writer_->create_chained(static_cast<int>(size));
    if (!buffer) return std::unexpected(buffer.error());
    if (auto w = writer_->write_chained(*buffer, 0, part); !w) return std::unexpected(w.error());
    original.push_back(*buffer);
    done += size;
  }
  // DBHandle.createBuffer(shadow): a buffer that fits in one starts as a copy, a larger one reads
  // through to the original until written.
  for (std::size_t i = 0; i < original.size(); ++i) {
    const std::size_t size = std::min(kMaxBuffer, bytes.size() - i * kMaxBuffer);
    auto buffer = writer_->create_chained(static_cast<int>(size));
    if (!buffer) return std::unexpected(buffer.error());
    if (writer_->chained_in_one_buffer(static_cast<int>(size))) {
      if (auto w = writer_->write_chained(*buffer, 0, bytes.subspan(i * kMaxBuffer, size)); !w) return std::unexpected(w.error());
    }
    layered.push_back(*buffer);
  }
  auto id = writer_->next_key(kFileBytes);
  if (!id) return std::unexpected(id.error());
  Record r;
  r.key = long_value(*id);
  r.values = {string_value(name), long_value(file_offset), long_value(static_cast<std::int64_t>(bytes.size())), int_array_value(original),
              int_array_value(layered)};
  if (auto w = writer_->put(kFileBytes, r); !w) return std::unexpected(w.error());
  return *id;
}

Result<Address> Editor::create_file_block(std::string_view name, Address given, std::int64_t file_bytes, std::uint64_t offset,
                                          std::uint64_t length, bool overlay) {
  if (auto r = check_block_name(name); !r) return std::unexpected(r.error());
  if (length == 0) return fail(Errc::InvalidArgument, "Length must be > 0, got 0");
  auto file = writer_->get("File Bytes", long_value(file_bytes));
  if (!file) return std::unexpected(file.error());
  if (!file->has_value()) return fail(Errc::NotFound, "no file bytes " + std::to_string(file_bytes));
  const auto size = static_cast<std::uint64_t>((**file).values[2].integer);
  // checkFileBytesRange.
  if (offset >= size) return fail(Errc::InvalidArgument, "Offset must be in range [0," + std::to_string(size - 1) + "], got " + std::to_string(offset));
  if (length > size - offset) {
    return fail(Errc::InvalidArgument, "Specified length extends beyond file bytes length");
  }
  Address start = given;
  if (overlay && !start.space->is_overlay()) {
    auto space = create_overlay_space(name, start, length);
    if (!space) return std::unexpected(space.error());
    start = *space;
  } else if (auto r = check_block_range(start, length, nullptr); !r) {
    return std::unexpected(r.error());
  }
  constexpr std::uint8_t kRead = 4;
  if (auto r = note_block_range(start, Address{start.space, start.offset + length - 1}); !r) return std::unexpected(r.error());
  auto id = writer_->next_key(kBlocks);
  if (!id) return std::unexpected(id.error());
  auto key = address_key(start);
  if (!key) return std::unexpected(key.error());
  Record block;
  block.key = long_value(*id);
  block.values = {string_value(name),  null_of(FieldKind::String), null_of(FieldKind::String), byte_value(kRead), long_value(*key),
                  long_value(static_cast<std::int64_t>(length)), int_value(new_block_segment(start))};
  if (auto w = writer_->put(kBlocks, block); !w) return std::unexpected(w.error());
  auto sub = writer_->next_key(kSubBlocks);
  if (!sub) return std::unexpected(sub.error());
  Record r;
  r.key = long_value(*sub);
  r.values = {long_value(*id), byte_value(SubBlock::FileBytes), long_value(static_cast<std::int64_t>(length)), long_value(0),
              int_value(static_cast<std::int32_t>(file_bytes)), long_value(static_cast<std::int64_t>(offset))};
  if (auto w = writer_->put(kSubBlocks, r); !w) return std::unexpected(w.error());
  if (auto r2 = add_block_to_trees(name, start, Address{start.space, start.offset + length - 1}); !r2) return std::unexpected(r2.error());
  return start;
}

Result<Address> Editor::create_block_from_bytes(std::string_view name, Address given, std::span<const std::byte> bytes, bool overlay) {
  const BlockRun all{0, bytes};
  return create_block_from_runs(name, given, bytes.size(), 0, std::span(&all, 1), overlay);
}

Result<Address> Editor::create_block_from_runs(std::string_view name, Address given, std::uint64_t length, std::uint8_t fill, std::span<const BlockRun> runs,
                                               bool overlay) {
  if (auto r = check_block_name(name); !r) return std::unexpected(r.error());
  for (const BlockRun& run : runs) {
    if (run.offset > length || run.bytes.size() > length - run.offset) return fail(Errc::InvalidArgument, "a run reaches past the block's end");
  }
  Address start = given;
  if (overlay && !start.space->is_overlay()) {
    auto space = create_overlay_space(name, start, length);
    if (!space) return std::unexpected(space.error());
    start = *space;
  } else if (auto r = check_block_range(start, length, nullptr); !r) {
    return std::unexpected(r.error());
  }
  constexpr std::uint8_t kRead = 4;
  if (auto r = note_block_range(start, Address{start.space, start.offset + length - 1}); !r) return std::unexpected(r.error());
  auto id = writer_->next_key(kBlocks);
  if (!id) return std::unexpected(id.error());
  auto key = address_key(start);
  if (!key) return std::unexpected(key.error());
  Record block;
  block.key = long_value(*id);
  block.values = {string_value(name),  null_of(FieldKind::String), null_of(FieldKind::String), byte_value(kRead), long_value(*key),
                  long_value(static_cast<std::int64_t>(length)), int_value(new_block_segment(start))};
  if (auto w = writer_->put(kBlocks, block); !w) return std::unexpected(w.error());
  // MemoryMapDBAdapterV3.createInitializedBlock: a buffer of the block's for each gigabyte, the
  // stream read into each in turn.
  for (std::uint64_t offset = 0; offset < length;) {
    const std::uint64_t size = std::min<std::uint64_t>(length - offset, kGigabyte);
    auto buffer = writer_->create_chained(static_cast<int>(size));
    if (!buffer) return std::unexpected(buffer.error());
    if (fill != 0) {
      const std::vector<std::byte> chunk(std::min<std::uint64_t>(size, 1U << 20), static_cast<std::byte>(fill));
      for (std::uint64_t done = 0; done < size;) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(size - done, chunk.size()));
        if (auto w = writer_->write_chained(*buffer, static_cast<int>(done), std::span(chunk).first(n)); !w) return std::unexpected(w.error());
        done += n;
      }
    }
    for (const BlockRun& run : runs) {
      const std::uint64_t first = std::max(run.offset, offset), last = std::min(run.offset + run.bytes.size(), offset + size);
      if (first >= last) continue;
      const auto part = run.bytes.subspan(static_cast<std::size_t>(first - run.offset), static_cast<std::size_t>(last - first));
      if (auto w = writer_->write_chained(*buffer, static_cast<int>(first - offset), part); !w) return std::unexpected(w.error());
    }
    auto sub = writer_->next_key(kSubBlocks);
    if (!sub) return std::unexpected(sub.error());
    Record r;
    r.key = long_value(*sub);
    r.values = {long_value(*id), byte_value(SubBlock::Buffer), long_value(static_cast<std::int64_t>(size)), long_value(static_cast<std::int64_t>(offset)),
                int_value(*buffer), long_value(0)};
    if (auto w = writer_->put(kSubBlocks, r); !w) return std::unexpected(w.error());
    offset += size;
  }
  if (auto r = add_block_to_trees(name, start, Address{start.space, start.offset + length - 1}); !r) return std::unexpected(r.error());
  return start;
}

Result<void> Editor::set_block_attributes(Address start, const std::optional<std::string>& comment, const std::optional<std::string>& source,
                                          std::uint8_t flags) {
  // The block may be this step's, which the program doesn't show yet: look in the table.
  auto key = address_key(start);
  if (!key) return std::unexpected(key.error());
  std::optional<Record> found;
  auto scanned = writer_->scan(kBlocks, [&](const Record& r) {
    if (r.values[kBlockStart].integer != *key) return true;
    found = r;
    return false;
  });
  if (!scanned) return scanned;
  if (!found) return fail(Errc::NotFound, "no memory block at " + program::ghidra_address_string(start));
  // MemoryBlockDB.setComment keeps an empty comment as it is.
  found->values[kBlockComment] = comment ? string_value(*comment) : null_of(FieldKind::String);
  found->values[kBlockSource] = source ? string_value(*source) : null_of(FieldKind::String);
  // Read, write and execute as MemoryBlockUtils gives them; volatile and artificial as the loader
  // sets them right after.
  found->values[kBlockFlags] = byte_value((found->values[kBlockFlags].integer & ~0x1f) | (flags & 0x1f));
  return writer_->put(kBlocks, *found);
}

Result<void> Editor::rename_fragments_at(Address at, std::string_view name) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  std::vector<std::int64_t> trees;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    trees.push_back(r.key.integer);
    return true;
  });
  if (!scanned) return scanned;
  for (const std::int64_t tree : trees) {
    RangeMap map(*writer_, *program_, "Fragment Addresses" + std::to_string(tree), FieldKind::Long, true, [this](Address a) { return address_key(a); });
    auto value = map.value_at(at);
    if (!value) return std::unexpected(value.error());
    if (!*value) continue;
    const std::string fragments = fragments_of(tree);
    auto row = writer_->get(fragments, long_value((*value)->integer));
    if (!row) return std::unexpected(row.error());
    if (!row->has_value() || (**row).values[0].bytes == name) continue;
    // ModuleManager.setName: a name a fragment or module already has is a DuplicateNameException.
    auto taken = writer_->keys_where(fragments, 0, string_value(name));
    if (!taken) return std::unexpected(taken.error());
    auto module = writer_->keys_where(modules_of(tree), 0, string_value(name));
    if (!module) return std::unexpected(module.error());
    if (!taken->empty() || !module->empty()) continue;
    Record r = **row;
    r.values[0] = string_value(name);
    if (auto w = writer_->put(fragments, r); !w) return w;
    if (auto b = bump_tree(tree); !b) return b;
  }
  return {};
}

Result<void> Editor::join_fragments(Address first, Address second) {
  std::vector<std::int64_t> trees;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    trees.push_back(r.key.integer);
    return true;
  });
  if (!scanned) return scanned;
  for (const std::int64_t tree : trees) {
    RangeMap map(*writer_, *program_, "Fragment Addresses" + std::to_string(tree), FieldKind::Long, true, [this](Address a) { return address_key(a); });
    auto one = map.value_at(first);
    if (!one) return std::unexpected(one.error());
    auto two = map.value_at(second);
    if (!two) return std::unexpected(two.error());
    if (!*one || !*two) continue;
    if ((**one).integer == (**two).integer) continue;
    auto extent = map.extent(**two);
    if (!extent) return std::unexpected(extent.error());
    if (!*extent) continue;
    // ModuleManager.move: the range must be in memory, or NotFoundException ends the join here.
    const auto [min, max] = **extent;
    bool contained = true;
    for (Address at = min; contained;) {
      const MemoryBlock* in = program_->block_at(at);
      contained = in != nullptr;
      if (!contained || in->end().offset >= max.offset) break;
      at = Address{at.space, in->end().offset + 1};
    }
    if (!contained) return {};
    if (auto r = map.paint(min, max, **one); !r) return r;
    if (auto r = bump_tree(tree); !r) return r;
    auto holds = map.holds(**two);
    if (!holds) return std::unexpected(holds.error());
    if (*holds) continue;
    // ProgramModule.removeChild, from each parent: each a change to the tree.
    auto parents = writer_->keys_where(links_of(tree), kLinkChild, long_value(-(*two)->integer));
    if (!parents) return std::unexpected(parents.error());
    if (auto r = delete_fragment(*writer_, tree, (*two)->integer); !r) return r;
    for (std::size_t i = 0; i < parents->size(); ++i) {
      if (auto r = bump_tree(tree); !r) return r;
    }
  }
  return {};
}

// The default tree (TreeManager.getDefaultRootModule: the first).
Result<std::int64_t> Editor::default_tree() {
  std::optional<std::int64_t> tree;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    tree = r.key.integer;
    return false;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (!tree) return fail(Errc::NotFound, "the program has no tree");
  return *tree;
}

Result<std::int64_t> Editor::tree_named(const std::optional<std::string>& name) {
  if (!name) return default_tree();
  std::optional<std::int64_t> tree;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    if (r.values[0].bytes == *name) tree = r.key.integer;
    return !tree;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (!tree) return fail(Errc::NotFound, "no tree " + *name);
  return *tree;
}

// A group of the tree by name: a module's id, or a fragment's negated (ModuleManager's names are
// unique in a tree). None where there's neither.
Result<std::optional<std::int64_t>> Editor::tree_group(std::int64_t tree, std::string_view name) {
  auto modules = writer_->keys_where(modules_of(tree), 0, string_value(std::string(name)));
  if (!modules) return std::unexpected(modules.error());
  if (!modules->empty()) return std::optional<std::int64_t>{modules->front().integer};
  auto fragments = writer_->keys_where(fragments_of(tree), 0, string_value(std::string(name)));
  if (!fragments) return std::unexpected(fragments.error());
  if (!fragments->empty()) return std::optional<std::int64_t>{-fragments->front().integer};
  return std::optional<std::int64_t>{};
}

Result<bool> Editor::tree_has_child(std::int64_t tree, const std::optional<std::string>& module, std::string_view name) {
  auto group = tree_group(tree, name);
  if (!group) return std::unexpected(group.error());
  if (!*group) return false;
  auto parent = tree_module(tree, module);
  if (!parent) return false;
  const std::string links = links_of(tree);
  auto keys = writer_->keys_where(links, kLinkChild, long_value(**group));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto row = writer_->get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value() && (**row).values[kLinkParent].integer == *parent) return true;
  }
  return false;
}

// A module by name, the root for none.
Result<std::int64_t> Editor::tree_module(std::int64_t tree, const std::optional<std::string>& name) {
  if (!name) return kRootModule;
  auto group = tree_group(tree, *name);
  if (!group) return std::unexpected(group.error());
  if (!*group || **group < 0) return fail(Errc::NotFound, "no module " + *name);
  return **group;
}

Result<void> Editor::create_tree_module(std::string_view name, const std::optional<std::string>& parent, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto in = tree_module(*tree, parent);
  if (!in) return std::unexpected(in.error());
  auto taken = tree_group(*tree, name);
  if (!taken) return std::unexpected(taken.error());
  if (*taken) return fail(Errc::InvalidArgument, std::string(name) + " already exists");
  // ModuleDBAdapter.createModuleRecord, then the link at the parent's end (moduleAdded).
  const std::string modules = modules_of(*tree), links = links_of(*tree);
  auto id = writer_->next_key(modules);
  if (!id) return std::unexpected(id.error());
  Record module;
  module.key = long_value(std::max<std::int64_t>(*id, 1));
  module.values = {string_value(std::string(name)), null_of(FieldKind::String), int_value(0)};
  if (auto w = writer_->put(modules, module); !w) return w;
  auto count = change_child_count(*writer_, *tree, *in, 1);
  if (!count) return std::unexpected(count.error());
  auto link = writer_->next_key(links);
  if (!link) return std::unexpected(link.error());
  Record pc;
  pc.key = long_value(*link);
  pc.values = {long_value(*in), module.key, int_value(static_cast<int>(*count) - 1)};
  if (auto w = writer_->put(links, pc); !w) return w;
  return bump_tree(*tree);
}

Result<void> Editor::rename_tree_group(std::string_view name, std::string_view new_name, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto group = tree_group(*tree, name);
  if (!group) return std::unexpected(group.error());
  if (!*group) return fail(Errc::NotFound, "no module or fragment " + std::string(name));
  if (name == new_name) return {};
  if (**group == kRootModule) return rename_program(new_name);  // ModuleDB.setName on the root
  auto taken = tree_group(*tree, new_name);
  if (!taken) return std::unexpected(taken.error());
  if (*taken) return fail(Errc::InvalidArgument, std::string(new_name) + " already exists");
  const bool fragment = **group < 0;
  const std::string table = fragment ? fragments_of(*tree) : modules_of(*tree);
  auto row = writer_->get(table, long_value(fragment ? -**group : **group));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no module or fragment " + std::string(name));
  Record r = **row;
  r.values[0] = string_value(std::string(new_name));
  if (auto w = writer_->put(table, r); !w) return w;
  return bump_tree(*tree);
}

Result<void> Editor::rename_program(std::string_view new_name) {
  Record info;
  info.key = string_value("Program Name");
  info.values = {string_value(std::string(new_name))};
  if (auto w = writer_->put("Program", info); !w) return w;
  std::vector<std::int64_t> trees;
  if (auto scanned = writer_->scan("Trees", [&](const Record& r) {
        trees.push_back(r.key.integer);
        return true;
      });
      !scanned) {
    return scanned;
  }
  for (const std::int64_t tree : trees) {
    // ModuleManager.setProgramName: the root's record, and the tree's twice (updateTreeRecord,
    // then nameChanged's).
    auto root = writer_->get(modules_of(tree), long_value(kRootModule));
    if (!root) return std::unexpected(root.error());
    if (!root->has_value()) continue;
    Record r = **root;
    r.values[0] = string_value(std::string(new_name));
    if (auto w = writer_->put(modules_of(tree), r); !w) return w;
    if (auto b = bump_tree(tree); !b) return b;
    if (auto b = bump_tree(tree); !b) return b;
  }
  program_->set_name(std::string(new_name));
  return {};
}

Result<void> Editor::reparent_tree_group(std::string_view name, const std::optional<std::string>& from, const std::optional<std::string>& to,
                                         const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto group = tree_group(*tree, name);
  if (!group) return std::unexpected(group.error());
  if (!*group) return fail(Errc::NotFound, std::string(name) + " was not found");
  auto old_parent = tree_module(*tree, from);
  if (!old_parent) return std::unexpected(old_parent.error());
  auto new_parent = tree_module(*tree, to);
  if (!new_parent) return std::unexpected(new_parent.error());
  const std::string links = links_of(*tree);
  // The old parent's link goes, the new parent's comes at its end, the old one's order is reset.
  auto keys = writer_->keys_where(links, kLinkChild, long_value(**group));
  if (!keys) return std::unexpected(keys.error());
  std::optional<db::Value> old_link;
  for (const db::Value& key : *keys) {
    auto row = writer_->get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value() && (**row).values[kLinkParent].integer == *old_parent) old_link = key;
  }
  if (!old_link) return fail(Errc::NotFound, std::string(name) + " was not found as a child");
  if (auto gone = writer_->erase(links, *old_link); !gone) return std::unexpected(gone.error());
  if (auto c = change_child_count(*writer_, *tree, *old_parent, -1); !c) return std::unexpected(c.error());
  auto count = change_child_count(*writer_, *tree, *new_parent, 1);
  if (!count) return std::unexpected(count.error());
  auto link = writer_->next_key(links);
  if (!link) return std::unexpected(link.error());
  Record pc;
  pc.key = long_value(*link);
  pc.values = {long_value(*new_parent), long_value(**group), int_value(static_cast<int>(*count) - 1)};
  if (auto w = writer_->put(links, pc); !w) return w;
  if (auto r = reset_child_order(*writer_, *tree, *old_parent); !r) return r;
  return bump_tree(*tree);
}

Result<void> Editor::remove_tree_child(std::string_view name, const std::optional<std::string>& parent, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto in = tree_module(*tree, parent);
  if (!in) return std::unexpected(in.error());
  auto group = tree_group(*tree, name);
  if (!group) return std::unexpected(group.error());
  if (!*group) return fail(Errc::NotFound, std::string(name) + " was not found");
  const std::string links = links_of(*tree);
  auto keys = writer_->keys_where(links, kLinkChild, long_value(**group));
  if (!keys) return std::unexpected(keys.error());
  std::optional<db::Value> mine;
  for (const db::Value& key : *keys) {
    auto row = writer_->get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value() && (**row).values[kLinkParent].integer == *in) mine = key;
  }
  if (!mine) return fail(Errc::NotFound, std::string(name) + " isn't a child there");
  // Its last parent: it goes too, and must be empty (NotEmptyException): a fragment of addresses,
  // a module of children (ModuleDB.removeModuleRecord).
  if (keys->size() == 1 && **group < 0) {
    RangeMap map(*writer_, *program_, "Fragment Addresses" + std::to_string(*tree), FieldKind::Long, true, [this](Address a) { return address_key(a); });
    auto holds = map.holds(long_value(-**group));
    if (!holds) return std::unexpected(holds.error());
    if (*holds) return fail(Errc::InvalidArgument, std::string(name) + " is not empty");
    if (auto r = delete_fragment(*writer_, *tree, -**group); !r) return r;
  } else if (keys->size() == 1) {
    auto row = writer_->get(modules_of(*tree), long_value(**group));
    if (!row) return std::unexpected(row.error());
    if (row->has_value() && (**row).values[kModuleChildCount].integer > 0) return fail(Errc::InvalidArgument, std::string(name) + " is not empty");
    if (auto gone = writer_->erase(links, *mine); !gone) return std::unexpected(gone.error());
    if (auto c = change_child_count(*writer_, *tree, *in, -1); !c) return std::unexpected(c.error());
    if (auto gone = writer_->erase(modules_of(*tree), long_value(**group)); !gone) return std::unexpected(gone.error());
    if (auto r = reset_child_order(*writer_, *tree, *in); !r) return r;
  } else {
    if (auto gone = writer_->erase(links, *mine); !gone) return std::unexpected(gone.error());
    if (auto c = change_child_count(*writer_, *tree, *in, -1); !c) return std::unexpected(c.error());
    if (auto r = reset_child_order(*writer_, *tree, *in); !r) return r;
  }
  return bump_tree(*tree);
}

// TreeManager.renameTree: the tree's record, without a new modification number
// (ModuleManager.setName).
Result<void> Editor::rename_tree(std::string_view name, std::string_view new_name) {
  if (name == new_name) return {};
  auto tree = tree_named(std::string(name));
  if (!tree) return fail(Errc::NotFound, "Tree named " + std::string(name) + " was not found");
  if (auto taken = tree_named(std::string(new_name)); taken) return fail(Errc::InvalidArgument, "Name " + std::string(new_name) + " already exists");
  auto row = writer_->get("Trees", long_value(*tree));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "Tree named " + std::string(name) + " was not found");
  Record r = **row;
  r.values[0] = string_value(std::string(new_name));
  return writer_->put("Trees", r);
}

// ModuleDB.setComment and FragmentDB.setComment: written only when it changes.
Result<void> Editor::set_tree_group_comment(std::string_view name, const std::optional<std::string>& comment, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto group = tree_group(*tree, name);
  if (!group) return std::unexpected(group.error());
  if (!*group) return fail(Errc::NotFound, "no module or fragment " + std::string(name));
  const bool fragment = **group < 0;
  const std::string table = fragment ? fragments_of(*tree) : modules_of(*tree);
  auto row = writer_->get(table, long_value(fragment ? -**group : **group));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no module or fragment " + std::string(name));
  Record r = **row;
  const db::Value& old = r.values[1];
  if (!old.null && comment && old.bytes == *comment) return {};
  r.values[1] = comment ? string_value(*comment) : null_of(FieldKind::String);
  if (auto w = writer_->put(table, r); !w) return w;
  return bump_tree(*tree);
}

// ModuleDB.moveChild: the child's link taken out of the module's order and put back at `index`.
Result<void> Editor::move_tree_child(std::string_view name, int index, const std::optional<std::string>& parent, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto in = tree_module(*tree, parent);
  if (!in) return std::unexpected(in.error());
  auto group = tree_group(*tree, name);
  if (!group) return std::unexpected(group.error());
  const std::string parent_name = parent ? *parent : program_->name();
  if (!*group) return fail(Errc::NotFound, std::string(name) + " is not a child of " + parent_name);
  const std::string links = links_of(*tree);
  auto keys = writer_->keys_where(links, kLinkParent, long_value(*in));
  if (!keys) return std::unexpected(keys.error());
  std::vector<Record> children;
  for (const db::Value& key : *keys) {
    auto row = writer_->get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value()) children.push_back(**row);
  }
  std::ranges::stable_sort(children, {}, [](const Record& r) { return r.values[kLinkOrder].integer; });
  auto at = std::ranges::find_if(children, [&](const Record& r) { return r.values[kLinkChild].integer == **group; });
  if (at == children.end()) return fail(Errc::NotFound, std::string(name) + " is not a child of " + parent_name);
  Record moved = *at;
  children.erase(at);
  if (index < 0 || static_cast<std::size_t>(index) > children.size()) return fail(Errc::InvalidArgument, "index " + std::to_string(index) + " is outside " + parent_name);
  children.insert(children.begin() + index, moved);
  for (std::size_t i = 0; i < children.size(); ++i) {
    if (children[i].values[kLinkOrder].integer == static_cast<std::int64_t>(i)) continue;
    children[i].values[kLinkOrder] = int_value(static_cast<int>(i));
    if (auto w = writer_->put(links, children[i]); !w) return w;
  }
  return bump_tree(*tree);
}

// MergeFolderCmd: the module's children go to `parent` (dropped where it already holds them), then
// the module leaves every parent, going with its last.
Result<void> Editor::merge_tree_module(std::string_view name, const std::optional<std::string>& parent, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto module = tree_group(*tree, name);
  if (!module) return std::unexpected(module.error());
  if (!*module || **module <= 0) return fail(Errc::NotFound, "no folder " + std::string(name));
  auto into = tree_module(*tree, parent);
  if (!into) return std::unexpected(into.error());
  if (!tree_has_child(*tree, parent, name).value_or(false)) return fail(Errc::NotFound, std::string(name) + " isn't a child of " + (parent ? *parent : program_->name()));
  const std::string links = links_of(*tree);
  auto child_links = writer_->keys_where(links, kLinkParent, long_value(**module));
  if (!child_links) return std::unexpected(child_links.error());
  std::vector<Record> children;
  for (const db::Value& key : *child_links) {
    auto row = writer_->get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value()) children.push_back(**row);
  }
  std::ranges::stable_sort(children, {}, [](const Record& r) { return r.values[kLinkOrder].integer; });
  auto name_of = [&](std::int64_t id) -> Result<std::string> {
    auto row = writer_->get(id < 0 ? fragments_of(*tree) : modules_of(*tree), long_value(id < 0 ? -id : id));
    if (!row) return std::unexpected(row.error());
    if (!row->has_value()) return fail(Errc::NotFound, "a program tree link without its group");
    return (**row).values[0].bytes;
  };
  for (const Record& link : children) {
    auto child = name_of(link.values[kLinkChild].integer);
    if (!child) return std::unexpected(child.error());
    auto held = tree_has_child(*tree, parent, *child);
    if (!held) return std::unexpected(held.error());
    if (*held) {
      if (auto r = remove_tree_child(*child, std::string(name), named); !r) return r;
    } else if (auto r = reparent_tree_group(*child, std::string(name), parent, named); !r) {
      return r;
    }
  }
  // Every parent of the module, as getParents lists them, the last taking the module with it.
  auto parent_links = writer_->keys_where(links, kLinkChild, long_value(**module));
  if (!parent_links) return std::unexpected(parent_links.error());
  std::vector<std::int64_t> parents;
  for (const db::Value& key : *parent_links) {
    auto row = writer_->get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value()) parents.push_back((**row).values[kLinkParent].integer);
  }
  for (const std::int64_t p : parents) {
    std::optional<std::string> pname;
    if (p != kRootModule) {
      auto n = name_of(p);
      if (!n) return std::unexpected(n.error());
      pname = *n;
    }
    if (auto r = remove_tree_child(name, pname, named); !r) return r;
  }
  return {};
}

Result<void> Editor::create_fragment_in(std::string_view name, const std::optional<std::string>& module, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto in = tree_module(*tree, module);
  if (!in) return std::unexpected(in.error());
  auto taken = tree_group(*tree, name);
  if (!taken) return std::unexpected(taken.error());
  if (*taken) return fail(Errc::InvalidArgument, std::string(name) + " already exists");
  auto made = create_fragment(*writer_, *tree, std::string(name), *in);
  if (!made) return std::unexpected(made.error());
  return bump_tree(*tree);
}

Result<void> Editor::link_tree_group(std::string_view name, const std::optional<std::string>& parent, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto in = tree_module(*tree, parent);
  if (!in) return std::unexpected(in.error());
  auto group = tree_group(*tree, name);
  if (!group) return std::unexpected(group.error());
  if (!*group) return fail(Errc::NotFound, std::string(name) + " was not found");
  const std::string links = links_of(*tree);
  auto keys = writer_->keys_where(links, kLinkChild, long_value(**group));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto row = writer_->get(links, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value() && (**row).values[kLinkParent].integer == *in) {
      return fail(Errc::InvalidArgument, std::string(name) + " already exists a child of " + (parent ? *parent : program_->name()));
    }
  }
  if (**group > 0) {
    // ModuleManager.isDescendant: what's under the module may not hold the one it's linked under
    // (the module itself isn't asked after).
    std::vector<std::int64_t> pending{**group};
    std::set<std::int64_t> seen;  // a module linked under itself would loop
    while (!pending.empty()) {
      const std::int64_t at = pending.back();
      pending.pop_back();
      if (!seen.insert(at).second) continue;
      auto children = writer_->keys_where(links, kLinkParent, long_value(at));
      if (!children) return std::unexpected(children.error());
      for (const db::Value& key : *children) {
        auto row = writer_->get(links, key);
        if (!row) return std::unexpected(row.error());
        if (!row->has_value()) continue;
        const std::int64_t child = (**row).values[kLinkChild].integer;
        if (child == *in) return fail(Errc::InvalidArgument, (parent ? *parent : program_->name()) + " is already a descendant of " + std::string(name));
        if (child > 0) pending.push_back(child);
      }
    }
  }
  auto count = change_child_count(*writer_, *tree, *in, 1);
  if (!count) return std::unexpected(count.error());
  auto link = writer_->next_key(links);
  if (!link) return std::unexpected(link.error());
  Record pc;
  pc.key = long_value(*link);
  pc.values = {long_value(*in), long_value(**group), int_value(static_cast<int>(*count) - 1)};
  if (auto w = writer_->put(links, pc); !w) return w;
  return bump_tree(*tree);
}

Result<void> Editor::move_to_fragment(std::string_view name, Address first, Address last) {
  std::optional<std::int64_t> tree;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    tree = r.key.integer;
    return false;
  });
  if (!scanned) return scanned;
  if (!tree) return fail(Errc::NotFound, "the program has no tree");
  const std::string fragments = fragments_of(*tree), links = links_of(*tree);
  // findFragment: the root's child of that name (a module's isn't a fragment).
  const auto child_of_root = [&](std::int64_t child) -> Result<bool> {
    auto keys = writer_->keys_where(links, kLinkChild, long_value(child));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& key : *keys) {
      auto row = writer_->get(links, key);
      if (!row) return std::unexpected(row.error());
      if (row->has_value() && (**row).values[kLinkParent].integer == kRootModule) return true;
    }
    return false;
  };
  auto modules = writer_->keys_where(modules_of(*tree), 0, string_value(std::string(name)));
  if (!modules) return std::unexpected(modules.error());
  for (const db::Value& m : *modules) {
    auto under = child_of_root(m.integer);
    if (!under) return std::unexpected(under.error());
    if (*under) return fail(Errc::InvalidArgument, std::string(name) + " is a module");
  }
  auto found = writer_->keys_where(fragments, 0, string_value(std::string(name)));
  if (!found) return std::unexpected(found.error());
  std::optional<std::int64_t> fragment;
  for (const db::Value& f : *found) {
    auto under = child_of_root(-f.integer);
    if (!under) return std::unexpected(under.error());
    if (*under) fragment = f.integer;
  }
  if (!fragment) {
    // ModuleDB.createFragment: a name the tree has anywhere is a DuplicateNameException.
    if (!found->empty() || !modules->empty()) return fail(Errc::InvalidArgument, std::string(name) + " already exists");
    auto made = create_fragment(*writer_, *tree, std::string(name));
    if (!made) return std::unexpected(made.error());
    fragment = *made;
    if (auto r = bump_tree(*tree); !r) return r;
  }
  return move_range_to(*tree, *fragment, first, last);
}

Result<void> Editor::move_into_fragment(std::string_view name, Address first, Address last, const std::optional<std::string>& named) {
  auto tree = tree_named(named);
  if (!tree) return std::unexpected(tree.error());
  auto group = tree_group(*tree, name);
  if (!group) return std::unexpected(group.error());
  if (!*group || **group > 0) return fail(Errc::NotFound, "no fragment " + std::string(name));
  return move_range_to(*tree, -**group, first, last);
}

// ModuleManager.move: the range must be in memory; what other fragments hold of it moves.
Result<void> Editor::move_range_to(std::int64_t tree, std::int64_t fragment, Address first, Address last) {
  for (Address at = first;;) {
    const MemoryBlock* in = program_->block_at(at);
    if (in == nullptr) return fail(Errc::NotFound, "Address range for " + program::ghidra_address_string(first) + ", " + program::ghidra_address_string(last) + " is not contained in memory");
    if (in->end().offset >= last.offset) break;
    at = Address{at.space, in->end().offset + 1};
  }
  RangeMap map(*writer_, *program_, "Fragment Addresses" + std::to_string(tree), FieldKind::Long, true, [this](Address a) { return address_key(a); });
  const db::Value to = long_value(fragment);
  if (auto r = map.change(first, last, [&](const std::optional<db::Value>& was) { return was ? std::optional(to) : std::nullopt; }); !r) return r;
  return bump_tree(tree);
}

// MemoryMapDB.createOverlaySpace: a space of its own over the block's, named for it.
Result<Address> Editor::create_overlay_space(std::string_view name, Address start, std::uint64_t length) {
  constexpr std::string_view kOverlays = "Overlay Spaces";
  if (length == 0) return fail(Errc::InvalidArgument, "A block has to have some length");
  if (start.space->max_offset() - start.offset < length - 1) return fail(Errc::InvalidArgument, "Block extends beyond the end of its address space");
  std::string fixed(name);
  for (char& c : fixed) {
    if (c == ':' || static_cast<unsigned char>(c) <= 0x20) c = '_';
  }
  std::string unique = fixed;
  for (int index = 1; program_->addresses().find(unique) != nullptr; ++index) unique = fixed + "." + std::to_string(index);
  if (writer_->find_table(kOverlays) == nullptr) {  // OverlaySpaceDBAdapterV1 waits for the first
    db::Schema s;
    s.version = 1;
    s.key_name = "ID";
    for (const char* column : {"Overlay Space Name", "Base Space Name"}) {
      db::Column c;
      c.name = column;
      c.type.kind = db::FieldKind::String;
      c.type.code = static_cast<std::uint8_t>(db::FieldKind::String);
      s.columns.push_back(std::move(c));
    }
    if (auto made = writer_->create_table(kOverlays, std::move(s)); !made) return std::unexpected(made.error());
  }
  auto id = writer_->next_key(kOverlays);
  if (!id) return std::unexpected(id.error());
  Record row;
  row.key = long_value(*id);
  row.values = {string_value(unique), string_value(start.space->name)};
  if (auto w = writer_->put(kOverlays, row); !w) return std::unexpected(w.error());
  auto space = program_->addresses().add_overlay(unique, start.space->name, *id);
  if (!space) return std::unexpected(space.error());
  return Address{*space, start.offset};
}

Result<void> Editor::create_mapped_block(std::string_view name, Address given, std::uint64_t length, Address mapped, bool bits, bool overlay) {
  if (auto r = check_block_name(name); !r) return r;
  const std::uint64_t source_length = bits ? (length - 1) / 8 : length - 1;
  if (length == 0) return fail(Errc::InvalidArgument, "A block has to have some length");
  if (mapped.space->max_offset() - mapped.offset < source_length) return fail(Errc::InvalidArgument, "Mapped range extends beyond the end of its address space");
  Address start = given;
  if (overlay && !start.space->is_overlay()) {
    auto space = create_overlay_space(name, start, length);
    if (!space) return std::unexpected(space.error());
    start = *space;
  } else if (auto r = check_block_range(start, length, nullptr); !r) {
    return r;
  }
  if (auto r = note_block_range(start, Address{start.space, start.offset + length - 1}); !r) return r;
  auto id = writer_->next_key(kBlocks);
  if (!id) return std::unexpected(id.error());
  auto key = address_key(start);
  if (!key) return std::unexpected(key.error());
  auto source = address_key(mapped);
  if (!source) return std::unexpected(source.error());
  Record block;
  block.key = long_value(*id);
  block.values = {string_value(name), null_of(FieldKind::String), null_of(FieldKind::String), byte_value(4), long_value(*key), long_value(static_cast<std::int64_t>(length)), int_value(new_block_segment(start))};
  if (auto w = writer_->put(kBlocks, block); !w) return w;
  auto sub = writer_->next_key(kSubBlocks);
  if (!sub) return std::unexpected(sub.error());
  Record r;
  r.key = long_value(*sub);
  r.values = {long_value(*id), byte_value(bits ? SubBlock::BitMapped : SubBlock::ByteMapped), long_value(static_cast<std::int64_t>(length)), long_value(0), int_value(0), long_value(*source)};
  if (auto w = writer_->put(kSubBlocks, r); !w) return w;
  return add_block_to_trees(name, start, Address{start.space, start.offset + length - 1});
}

// ProgramDB.setImageBase, and SymbolManager.imageBaseChanged for what's pinned where it was.
Result<void> Editor::set_image_base(Address base, const listing::ListingModel& model) {
  if (base.offset > base.space->max_offset()) return fail(Errc::InvalidArgument, "That base is outside the address space");
  if (base.space->segmented && program::segment_offset(*base.space, base.offset, program::default_segment(*base.space, base.offset)) != 0) return fail(Errc::InvalidArgument, "Segmented base address must have a 0 segment offset");
  const Address old = program_->image_base();
  if (base == old) return {};
  if (base.space != program_->addresses().default_space()) return fail(Errc::InvalidArgument, "Base address must be default space");
  for (const MemoryBlock& b : program_->blocks()) {
    if (b.start.space != base.space) continue;
    const std::uint64_t mask = base.space->max_offset();
    const std::uint64_t start = (base.offset + (b.start.offset - old.offset)) & mask;
    if (mask - start < b.length - 1) return fail(Errc::InvalidArgument, "wrapped memory block: " + b.name);
  }
  std::vector<std::pair<std::int64_t, Address>> pinned;
  for (const program::Symbol& s : model.symbols().all()) {
    if (s.pinned && s.address.space == base.space) pinned.emplace_back(s.id, s.address);
  }
  program_->set_image_base(base);
  // TreeManager.imageBaseChanged(commit): every tree's modification number.
  std::vector<std::int64_t> trees;
  if (auto scanned = writer_->scan("Trees", [&](const Record& r) {
        trees.push_back(r.key.integer);
        return true;
      });
      !scanned) {
    return scanned;
  }
  for (const std::int64_t tree : trees) {
    if (auto b = bump_tree(tree); !b) return b;
  }
  char text[32];
  std::snprintf(text, sizeof text, "%llx", static_cast<unsigned long long>(base.offset));
  Record info;
  info.key = string_value("Image Offset");
  info.values = {string_value(text)};
  if (auto w = writer_->put("Program", info); !w) return w;
  std::set<std::int64_t> fixups;
  for (const auto& [id, before] : pinned) {
    auto record = symbol(id);
    if (!record) return std::unexpected(record.error());
    const std::int64_t now = record->values[kAddress].integer;
    auto key = address_key(before);
    if (!key) return std::unexpected(key.error());
    fixups.insert(now);
    fixups.insert(*key);
    auto there = symbols_at(*key);
    if (!there) return std::unexpected(there.error());
    const auto match = std::ranges::find_if(*there, [&](const Record& r) { return symbol_name(r) == symbol_name(*record) && r.values[kParent].integer == record->values[kParent].integer; });
    const bool function = record->values[kType].integer == function_type_;
    if (match != there->end()) {
      Record found = *match;
      found.values[kFlags] = byte_value(static_cast<int>(found.values[kFlags].integer) | kPinnedFlag);
      if (auto w = write_symbol(found); !w) return w;
      if (!function) {
        if (auto gone = remove_symbol(id); !gone) return std::unexpected(gone.error());
        continue;
      }
    } else if (function) {
      auto label = create_label(before, symbol_name(*record), record->values[kParent].integer, source_of(*record));
      if (!label) return std::unexpected(label.error());
      auto made = symbol(*label);
      if (!made) return std::unexpected(made.error());
      made->values[kFlags] = byte_value(static_cast<int>(made->values[kFlags].integer) | kPinnedFlag);
      if (auto w = write_symbol(*made); !w) return w;
    } else {
      Record r = *record;
      r.values[kAddress] = long_value(*key);
      r.values[kPrimary] = long_value(*key);  // as moveLowLevel, until fix_primary_symbols
      if (auto w = write_symbol(r); !w) return w;
      continue;
    }
    // fixupPinnedFunctionSymbolAfterRebase: it stays with its code, and takes what's there.
    Record f = *record;
    f.values[kFlags] = byte_value(static_cast<int>(f.values[kFlags].integer) & ~kPinnedFlag);
    auto here = symbols_at(now);
    if (!here) return std::unexpected(here.error());
    std::string name;
    std::int64_t parent = kGlobalNamespace;
    int source = default_source_;
    if (here->size() > 1) {
      const Record& promoted = (*here)[1];
      name = symbol_name(promoted);
      parent = promoted.values[kParent].integer;
      source = source_of(promoted);
      if (auto gone = remove_symbol(promoted.key.integer); !gone) return std::unexpected(gone.error());
    }
    f.values[kName] = string_value(name);
    f.values[kParent] = long_value(parent);
    f.values[kFlags].integer = (f.values[kFlags].integer & ~(kSourceLowBits | kSourceHighBit)) | (source & kSourceLowBits) | ((source & 0x4) != 0 ? kSourceHighBit : 0);
    if (auto w = write_symbol(f); !w) return w;
  }
  return fix_primary_symbols(fixups);
}

// ModuleManager.addMemoryBlock, in each tree.
namespace {

// The tables a tree keeps, as ModuleManager makes them: the profile lists tree 0's.
constexpr std::array<std::string_view, 4> kTreeTables{"Parent/Child Relationships", "Module Table", "Fragment Table", "Fragment Addresses"};

}  // namespace

Result<bool> Editor::remove_tree(std::string_view name) {
  std::optional<std::int64_t> tree;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    if (r.values[0].bytes == name) tree = r.key.integer;
    return !tree;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (!tree) return false;
  if (auto r = writer_->erase("Trees", long_value(*tree)); !r) return std::unexpected(r.error());
  // ModuleManager.dispose: the fragment address map, then the tables.
  for (const std::string_view table : {kTreeTables[3], kTreeTables[0], kTreeTables[1], kTreeTables[2]}) {
    const std::string named = std::string(table) + std::to_string(*tree);
    if (writer_->find_table(named) == nullptr) continue;
    if (auto r = writer_->delete_table(named); !r) return std::unexpected(r.error());
  }
  return true;
}

Result<bool> Editor::create_tree(std::string_view name, bool if_none) {
  bool any = false, taken = false;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    any = true;
    taken = taken || r.values[0].bytes == name;
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (if_none && any) return false;
  if (taken) return fail(Errc::InvalidArgument, "Root module named " + std::string(name) + " already exists");
  auto key = writer_->next_key("Trees");
  if (!key) return std::unexpected(key.error());
  const std::int64_t tree = *key;
  Record record;
  record.key = long_value(tree);
  record.values = {string_value(std::string(name)), long_value(0)};
  if (auto r = writer_->put("Trees", record); !r) return std::unexpected(r.error());
  // The tables, as tree 0's are, with their indexes.
  const compat::Profile& profile = (*profile_);
  for (const std::string_view family : {kTreeTables[0], kTreeTables[1], kTreeTables[2]}) {
    const std::string zero = std::string(family) + "0";
    const auto layout = std::ranges::find(profile.program_layouts, zero, &compat::TableLayout::name);
    if (layout == profile.program_layouts.end()) return fail(Errc::Unsupported, "the profile has no layout for " + zero);
    std::vector<int> any_order;
    auto schema = db::schema_of(*layout, any_order);
    if (!schema) return std::unexpected(schema.error());
    std::vector<int> indexes;
    for (const compat::NewTable& t : profile.new_program_tables) {
      if (t.name != zero || t.indexed_column.empty()) continue;
      const auto column = std::ranges::find(schema->columns, t.indexed_column, &db::Column::name);
      if (column != schema->columns.end()) indexes.push_back(static_cast<int>(column - schema->columns.begin()));
    }
    if (auto r = writer_->create_table(std::string(family) + std::to_string(tree), std::move(*schema), indexes); !r) return std::unexpected(r.error());
  }
  // The root module, named for the program.
  Record root;
  root.key = long_value(kRootModule);
  root.values = {string_value(program_->name()), null_of(db::FieldKind::String), int_value(0)};
  if (auto r = writer_->put(modules_of(tree), root); !r) return std::unexpected(r.error());
  // addMemoryBlocks: a fragment for each block, in address order.
  for (const program::MemoryBlock& b : program_->blocks()) {
    if (auto r = add_block_to_tree(tree, b.name, b.start, b.end()); !r) return std::unexpected(r.error());
  }
  return true;
}

Result<void> Editor::add_block_to_trees(std::string_view name, Address first, Address last) {
  std::vector<std::int64_t> trees;
  auto scanned = writer_->scan("Trees", [&](const Record& r) {
    trees.push_back(r.key.integer);
    return true;
  });
  if (!scanned) return scanned;
  for (const std::int64_t tree : trees) {
    if (auto r = add_block_to_tree(tree, name, first, last); !r) return r;
  }
  return {};
}

// ModuleManager.addMemoryBlock: a fragment of the block's name anywhere in the tree, else a new one
// in the root (".n" until the name's free), its range the block's.
Result<void> Editor::add_block_to_tree(std::int64_t tree, std::string_view name, Address first, Address last) {
  {
    const std::string fragments = fragments_of(tree);
    auto found = writer_->keys_where(fragments, 0, string_value(name));
    if (!found) return std::unexpected(found.error());
    std::int64_t fragment = 0;
    if (!found->empty()) {
      fragment = found->front().integer;
    } else {
      // createFragmentAdjustNameAsNeeded.
      std::string wanted(name);
      for (int counter = 1;; ++counter) {
        auto taken = writer_->keys_where(fragments, 0, string_value(wanted));
        if (!taken) return std::unexpected(taken.error());
        auto module = writer_->keys_where(modules_of(tree), 0, string_value(wanted));
        if (!module) return std::unexpected(module.error());
        if (taken->empty() && module->empty()) break;
        wanted = std::string(name) + "." + std::to_string(counter);
      }
      auto made = create_fragment(*writer_, tree, wanted);
      if (!made) return std::unexpected(made.error());
      fragment = *made;
      if (auto r = bump_tree(tree); !r) return r;  // ModuleManager.fragmentAdded
    }
    RangeMap map(*writer_, *program_, "Fragment Addresses" + std::to_string(tree), FieldKind::Long, true, [this](Address a) { return address_key(a); });
    if (auto r = map.paint(first, last, long_value(fragment)); !r) return r;
    if (auto r = bump_tree(tree); !r) return r;
  }
  return {};
}

// TreeManager.updateTreeRecord.
Result<void> Editor::bump_tree(std::int64_t tree) {
  auto row = writer_->get("Trees", long_value(tree));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return {};
  Record r = **row;
  r.values[1] = long_value(r.values[1].integer + 1);
  return writer_->put("Trees", r);
}

// MemoryBlockDB.putBytes: into a buffer, or over a file's bytes.
Result<void> Editor::write_bytes(Address at, std::span<const std::byte> data, const listing::ListingModel& model, bool force) {
  if (data.empty()) return {};
  // checkRangeForInstructions, of the code this step hasn't cleared.
  const auto gone = [&](Address first) {
    return std::ranges::any_of(cleared_, [&](const auto& range) { return range.first <= first && first <= range.second; });
  };
  if (const auto over = force ? std::nullopt : model.instruction_over(at); over && !gone(*over)) {
    return fail(Errc::InvalidArgument, "Memory change conflicts with instruction at " + program::ghidra_address_string(*over));
  }
  for (std::uint64_t o = at.offset, end = at.offset + data.size(); !force && o < end; ++o) {
    if (const auto unit = model.defined_unit(Address{at.space, o}); unit && unit->instruction && !gone(unit->first)) {
      return fail(Errc::InvalidArgument, "Memory change conflicts with instruction at " + program::ghidra_address_string(unit->first));
    }
  }
  std::size_t done = 0;
  while (done < data.size()) {
    const Address here{at.space, at.offset + done};
    const MemoryBlock* block = program_->block_at(here);
    if (block == nullptr) return fail(Errc::InvalidArgument, "Address " + program::ghidra_address_string(here) + " does not exist in memory");
    const std::uint64_t in_block = here.offset - block->start.offset;
    const SubBlock* sub = nullptr;
    for (const SubBlock& s : block->subs) {
      if (s.offset <= in_block && in_block < s.offset + s.length) sub = &s;
    }
    if (sub == nullptr) return fail(Errc::InvalidArgument, "no bytes at " + program::ghidra_address_string(here));
    const std::uint64_t in_sub = in_block - sub->offset;
    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(sub->length - in_sub, data.size() - done));
    const auto part = data.subspan(done, n);
    if (sub->type == SubBlock::Buffer) {
      if (auto w = writer_->write_chained(sub->int_data, static_cast<int>(in_sub), part); !w) return w;
    } else if (sub->type == SubBlock::FileBytes) {
      const auto file = std::ranges::find(program_->file_bytes(), static_cast<std::int64_t>(sub->int_data), &program::FileBytes::id);
      if (file == program_->file_bytes().end()) return fail(Errc::NotFound, "no file bytes for this block");
      const auto buffer_size = static_cast<std::uint64_t>(file->modified.front().size());
      std::uint64_t offset = static_cast<std::uint64_t>(sub->long_data) + in_sub;
      std::size_t written = 0;
      while (written < n) {
        const auto index = static_cast<std::size_t>(offset / buffer_size);
        const auto inside = offset % buffer_size;
        const auto run = static_cast<std::size_t>(std::min<std::uint64_t>(buffer_size - inside, n - written));
        if (auto w = writer_->write_chained(file->modified_ids.at(index), static_cast<int>(inside), part.subspan(written, run), file->original_ids.at(index)); !w) return w;
        written += run;
        offset += run;
      }
    } else if (sub->type == SubBlock::Uninitialized) {
      return fail(Errc::InvalidArgument, "Attempted to write to an uninitialized block");
    } else if (sub->type == SubBlock::ByteMapped) {
      // ByteMappedSubMemoryBlock.putBytes, for the one-to-one mapping of what's made here.
      if (sub->int_data != 0) return fail(Errc::Unsupported, "Writing through a byte mapping that isn't one-to-one isn't done");
      const Address source = program_->decode(sub->long_data);
      if (auto w = write_bytes({source.space, source.offset + in_sub}, part, model); !w) return w;
    } else {
      // BitMappedSubMemoryBlock: each byte here is a bit there.
      const Address source = program_->decode(sub->long_data);
      for (std::size_t i = 0; i < n; ++i) {
        const std::uint64_t bit = in_sub + i;
        const Address at_source{source.space, source.offset + bit / 8};
        std::byte value{0};
        const MemoryBlock* holder = program_->block_at(at_source);
        if (holder == nullptr || !program_->read_block(*holder, at_source.offset - holder->start.offset, std::span(&value, 1))) return fail(Errc::InvalidArgument, "Address " + program::ghidra_address_string(at_source) + " does not exist in memory");
        const auto mask = static_cast<std::byte>(1U << (bit % 8));
        value = part[i] == std::byte{0} ? value & ~mask : value | mask;
        if (auto w = write_bytes(at_source, std::span(&value, 1), model); !w) return w;
      }
    }
    done += n;
  }
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  writer_->note_change(kBytes, long_value(*key), static_cast<std::int64_t>(data.size()));
  written_.write(at, data);
  return {};
}

Result<void> Editor::bytes_now(Address at, std::span<std::byte> out) const {
  if (auto r = program_->read(at, out); !r) return r;
  written_.overlay(at, out);
  return {};
}

// MemoryBlockDB.split.
Result<void> Editor::split_block(std::string_view name, Address at) {
  const MemoryBlock* block = block_named(name);
  if (block == nullptr) return fail(Errc::NotFound, "no memory block " + std::string(name));
  return split_block(*block, at);
}

Result<void> Editor::split_block(const MemoryBlock& found, Address at) {
  const MemoryBlock* block = &found;
  if (at.space != block->start.space || at <= block->start || block->end() < at) return fail(Errc::InvalidArgument, at == block->start ? "Split cannot be done on block start address" : "Block must contain split address");
  for (const SubBlock& sub : block->subs) {
    if (sub.type == SubBlock::BitMapped) return fail(Errc::InvalidArgument, "Split cannot be done on a bit-mapped block");
    if (sub.type == SubBlock::ByteMapped && sub.int_data != 0) return fail(Errc::InvalidArgument, "Split cannot be done on a byte-mapped block that isn't one-to-one");
  }
  const std::uint64_t offset = at.offset - block->start.offset;
  auto row = writer_->get(kBlocks, long_value(block->id));
  if (!row) return std::unexpected(row.error());
  Record first = **row;
  first.values[kBlockLength] = long_value(static_cast<std::int64_t>(offset));
  if (auto w = writer_->put(kBlocks, first); !w) return w;
  auto id = writer_->next_key(kBlocks);
  if (!id) return std::unexpected(id.error());
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  Record second = first;
  second.key = long_value(*id);
  second.values[kBlockName] = string_value(block->name + ".split");
  second.values[kBlockComment] = null_of(FieldKind::String);
  second.values[kBlockSource] = null_of(FieldKind::String);
  second.values[kBlockStart] = long_value(*key);
  second.values[kBlockLength] = long_value(static_cast<std::int64_t>(block->length - offset));
  // The split address is the block's start moved along (Address.add), which keeps its segment
  // where the offset stays 16-bit.
  if (at.space->segmented && !at.space->is_overlay()) second.values[kBlockSegment] = int_value(static_cast<std::int32_t>(program::segment_within(*at.space, at.offset, block->segment)));
  if (auto w = writer_->put(kBlocks, second); !w) return w;
  std::int64_t moved = 0;
  for (const SubBlock& s : block->subs) {
    if (s.offset + s.length <= offset) continue;
    auto sub = writer_->get(kSubBlocks, long_value(s.id));
    if (!sub) return std::unexpected(sub.error());
    Record r = **sub;
    if (s.offset < offset) {
      // SubMemoryBlock.split: the tail becomes a record of its own.
      const auto inside = static_cast<std::int64_t>(offset - s.offset);
      r.values[kSubLength] = long_value(inside);
      if (auto w = writer_->put(kSubBlocks, r); !w) return w;
      auto next = writer_->next_key(kSubBlocks);
      if (!next) return std::unexpected(next.error());
      Record tail = r;
      tail.key = long_value(*next);
      tail.values[kSubParent] = long_value(*id);
      tail.values[kSubStart] = long_value(0);
      tail.values[kSubLength] = long_value(static_cast<std::int64_t>(s.length) - inside);
      if (s.type == SubBlock::Buffer) {
        auto rest = writer_->split_chained(s.int_data, static_cast<int>(inside));
        if (!rest) return std::unexpected(rest.error());
        tail.values[kSubInt] = int_value(*rest);
      } else if (s.type == SubBlock::FileBytes) {
        tail.values[kSubLong] = long_value(s.long_data + inside);
      } else if (s.type == SubBlock::ByteMapped) {
        const Address source = program_->decode(s.long_data);
        auto mapped = address_key({source.space, source.offset + static_cast<std::uint64_t>(inside)});
        if (!mapped) return std::unexpected(mapped.error());
        tail.values[kSubLong] = long_value(*mapped);
      }
      if (auto w = writer_->put(kSubBlocks, tail); !w) return w;
      moved = static_cast<std::int64_t>(s.length) - inside;
      continue;
    }
    r.values[kSubParent] = long_value(*id);
    r.values[kSubStart] = long_value(moved);
    moved += static_cast<std::int64_t>(s.length);
    if (auto w = writer_->put(kSubBlocks, r); !w) return w;
  }
  return {};
}

// MemoryBlockDB.join.
Result<void> Editor::join_blocks(std::string_view one, std::string_view two) {
  return join_block_pair(block_named(one), block_named(two));
}

Result<void> Editor::join_blocks_at(Address one, Address two) {
  // Blocks may share a name (Ghidra lets them): these are the ones starting there.
  const auto starting = [this](Address at) -> const MemoryBlock* {
    const MemoryBlock* b = program_->block_at(at);
    return b != nullptr && b->start == at ? b : nullptr;
  };
  return join_block_pair(starting(one), starting(two));
}

Result<void> Editor::join_block_pair(const MemoryBlock* a, const MemoryBlock* b) {
  if (a == nullptr || b == nullptr) return fail(Errc::NotFound, "no such memory block");
  if (b->start < a->start) std::swap(a, b);
  if (a->mapped() || b->mapped()) return fail(Errc::InvalidArgument, "Cannot join mapped blocks");
  if (a->initialized() != b->initialized()) return fail(Errc::InvalidArgument, "Both blocks must be either initialized or uninitialized");
  if (a->start.space != b->start.space || a->end().offset + 1 != b->start.offset) return fail(Errc::InvalidArgument, "Blocks are not contiguous");
  auto row = writer_->get(kBlocks, long_value(a->id));
  if (!row) return std::unexpected(row.error());
  Record first = **row;
  first.values[kBlockLength] = long_value(static_cast<std::int64_t>(a->length + b->length));
  if (auto w = writer_->put(kBlocks, first); !w) return w;
  auto start = static_cast<std::int64_t>(a->length);
  const SubBlock& last = a->subs.back();
  std::size_t index = 0;
  // possiblyMergeSubBlocks: the sub-blocks that meet become one, if they can.
  const SubBlock& next = b->subs.front();
  const bool same_buffer = last.type == SubBlock::Buffer && next.type == SubBlock::Buffer && last.length + next.length <= static_cast<std::uint64_t>(kGigabyte);
  const bool same_file = last.type == SubBlock::FileBytes && next.type == SubBlock::FileBytes && last.int_data == next.int_data && next.long_data == last.long_data + static_cast<std::int64_t>(last.length);
  const bool both_empty = last.type == SubBlock::Uninitialized && next.type == SubBlock::Uninitialized;
  if (same_buffer || same_file || both_empty) {
    if (same_buffer) {
      if (auto r = writer_->join_chained(last.int_data, next.int_data); !r) return r;
    }
    auto sub = writer_->get(kSubBlocks, long_value(last.id));
    if (!sub) return std::unexpected(sub.error());
    Record r = **sub;
    r.values[kSubLength] = long_value(static_cast<std::int64_t>(last.length + next.length));
    if (auto w = writer_->put(kSubBlocks, r); !w) return w;
    auto gone = writer_->erase(kSubBlocks, long_value(next.id));
    if (!gone) return std::unexpected(gone.error());
    start += static_cast<std::int64_t>(next.length);
    index = 1;
  }
  for (; index < b->subs.size(); ++index) {
    const SubBlock& s = b->subs[index];
    auto sub = writer_->get(kSubBlocks, long_value(s.id));
    if (!sub) return std::unexpected(sub.error());
    Record r = **sub;
    r.values[kSubParent] = long_value(a->id);
    r.values[kSubStart] = long_value(start);
    start += static_cast<std::int64_t>(s.length);
    if (auto w = writer_->put(kSubBlocks, r); !w) return w;
  }
  auto gone = writer_->erase(kBlocks, long_value(b->id));
  if (!gone) return std::unexpected(gone.error());
  return {};
}

// ProgramDB.deleteAddressRange, then MemoryBlockDB.delete.
Result<void> Editor::remove_block(std::string_view name, listing::ListingModel& model) {
  const MemoryBlock* block = block_named(name);
  if (block == nullptr) return fail(Errc::NotFound, "no memory block " + std::string(name));
  const Address first = block->start, last = block->end();
  const auto inside = [&](Address a) { return a.space == first.space && first.offset <= a.offset && a.offset <= last.offset; };
  // SourceFileManagerDB.deleteAddressRange, the last manager, so the first to go.
  if (auto r = delete_source_map(first, last); !r) return r;
  if (auto r = clear_code_units(first, last, true, model); !r) return r;

  // FunctionManagerDB.deleteAddressRange: what starts here goes, the rest loses what's here.
  std::vector<Address> gone_functions;
  std::vector<std::pair<std::int64_t, Ranges>> shrunk;
  for (const program::Function& f : model.functions().all()) {
    if (f.external) continue;
    if (inside(f.entry)) {
      gone_functions.push_back(f.entry);
      continue;
    }
    if (std::ranges::none_of(f.body, [&](const auto& r) { return r.first.space == first.space && r.first.offset <= last.offset && first.offset <= r.second.offset; })) continue;
    program::AddressSet kept;
    for (const auto& [from, to] : f.body) kept.add(from, to);
    kept.remove(first, last);
    Ranges ranges;
    for (const auto& r : kept.ranges()) ranges.emplace_back(r.first, r.last);
    shrunk.emplace_back(f.symbol->id, std::move(ranges));
  }
  for (const Address& entry : gone_functions) {
    if (auto r = remove_function(entry); !r) return std::unexpected(r.error());
  }
  for (const auto& [id, ranges] : shrunk) {
    if (auto r = set_function_body(id, ranges); !r) return r;
  }
  // SymbolManager.deleteAddressRange.
  std::vector<std::int64_t> symbols;
  for (const program::Symbol& s : model.symbols().all()) {
    if (inside(s.address) && s.type != model.symbols().function_type) symbols.push_back(s.id);
  }
  for (const std::int64_t id : symbols) {
    if (auto probe = symbol(id); !probe) continue;
    if (auto r = remove_symbol(id); !r) return std::unexpected(r.error());
  }
  // ReferenceDBManager.deleteAddressRange, from and to.
  std::set<Address> targets;
  for (const auto& [to, sources] : model.references().to()) {
    if (inside(to)) targets.insert(to);
  }
  for (const Address& to : targets) {
    if (auto r = remove_references_to(to); !r) return r;
  }
  // CodeManager.deleteAddressRange: the comments, and their history.
  program::AddressSet range;
  range.add(first, last);
  if (auto r = clear_table(kComments, range); !r) return r;
  std::vector<db::Value> history;
  if (auto r = writer_->scan(kCommentHistory, [&](const Record& row) {
        if (range.contains(program_->decode(row.values[0].integer))) history.push_back(row.key);
        return true;
      });
      !r) {
    return r;
  }
  for (const db::Value& key : history) {
    if (auto gone = writer_->erase(kCommentHistory, key); !gone) return std::unexpected(gone.error());
  }
  // BookmarkDBManager.removeBookmarks.
  for (const listing::ListingModel::Mark& mark : model.marks(first, last)) {
    if (auto gone = remove_bookmark(mark.address, mark.type, mark.category); !gone) return std::unexpected(gone.error());
  }
  // ModuleManager.removeMemoryBlock: fragments that end up with nothing go.
  std::vector<std::int64_t> trees;
  if (auto scanned = writer_->scan("Trees", [&](const Record& r) {
        trees.push_back(r.key.integer);
        return true;
      });
      !scanned) {
    return scanned;
  }
  for (const std::int64_t tree : trees) {
    RangeMap map(*writer_, *program_, "Fragment Addresses" + std::to_string(tree), FieldKind::Long, true, [this](Address a) { return address_key(a); });
    auto touched = map.values_in(first, last);
    if (!touched) return std::unexpected(touched.error());
    if (auto r = map.paint(first, last, std::nullopt); !r) return r;
    for (const db::Value& fragment : *touched) {
      auto holds = map.holds(fragment);
      if (!holds) return std::unexpected(holds.error());
      if (*holds) continue;
      // removeFragment: ProgramModule.removeChild from each parent, each a change to the tree.
      auto parents = writer_->keys_where(links_of(tree), kLinkChild, long_value(-fragment.integer));
      if (!parents) return std::unexpected(parents.error());
      if (auto r = delete_fragment(*writer_, tree, fragment.integer); !r) return r;
      for (std::size_t i = 0; i < parents->size(); ++i) {
        if (auto r = bump_tree(tree); !r) return r;
      }
    }
    if (auto r = bump_tree(tree); !r) return r;
  }
  for (const SubBlock& s : block->subs) {
    if (s.type == SubBlock::Buffer) {
      if (auto r = writer_->delete_chained(s.int_data); !r) return r;
    }
    if (auto gone = writer_->erase(kSubBlocks, long_value(s.id)); !gone) return std::unexpected(gone.error());
  }
  const program::AddressSpace* overlay = first.space->is_overlay() ? first.space : nullptr;
  if (auto gone = writer_->erase(kBlocks, long_value(block->id)); !gone) return std::unexpected(gone.error());
  // attemptOverlaySpaceRemoval: an overlay goes with its last block.
  if (overlay != nullptr) {
    bool used = false;
    auto scanned = writer_->scan(kBlocks, [&](const Record& r) {
      used = used || program_->decode(r.values[kBlockStart].integer).space == overlay;
      return !used;
    });
    if (!scanned) return scanned;
    if (!used) {
      auto gone = writer_->erase("Overlay Spaces", long_value(overlay->overlay_id));
      if (!gone) return std::unexpected(gone.error());
      // AddressMapDBAdapterV1.deleteOverlaySpace.
      std::vector<Record> bases;
      if (auto r = writer_->scan(kAddressMap, [&](const Record& row) {
            if (row.values[0].bytes == overlay->name) bases.push_back(row);
            return true;
          });
          !r) {
        return r;
      }
      for (Record& row : bases) {
        row.values[2].integer = 1;
        if (auto w = writer_->put(kAddressMap, row); !w) return w;
      }
    }
  }
  return {};
}

}  // namespace geryon::edit
