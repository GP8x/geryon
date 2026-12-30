// SourceFileManagerDB: the SourceFiles and SourceMap tables, each made with its first record
// (SourceFileAdapterV0, SourceMapAdapterV0).

#include <algorithm>
#include <format>
#include <limits>
#include <tuple>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/program/symbols.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;
using program::SourceFile;

namespace {

constexpr std::string_view kSourceFiles = "SourceFiles", kSourceMap = "SourceMap";
constexpr int kPath = 0, kIdType = 1, kIdentifier = 2;
constexpr int kFileAndLine = 0, kBase = 1, kLength = 2;

db::Schema long_keyed(std::vector<std::pair<std::string, FieldKind>> columns, int sparse = -1) {
  db::Schema s;
  s.version = 0;
  s.key_name = "ID";
  s.key = *db::FieldType::decode(static_cast<std::uint8_t>(FieldKind::Long));
  for (std::size_t i = 0; i < columns.size(); ++i) {
    s.columns.push_back(db::Column{.name = std::move(columns[i].first), .type = *db::FieldType::decode(static_cast<std::uint8_t>(columns[i].second)),
                                   .sparse = static_cast<int>(i) == sparse});
  }
  return s;
}

/// One SourceMap record.
struct Entry {
  std::int64_t key = 0;
  std::int64_t file_and_line = 0;
  Address base;
  std::int64_t length = 0;
  [[nodiscard]] std::int64_t file() const { return file_and_line >> 32; }
  [[nodiscard]] std::int32_t line() const { return static_cast<std::int32_t>(file_and_line & 0xffffffff); }
  /// getEndAddress: the last address, or the base for an entry of no length.
  [[nodiscard]] Address end() const {
    if (length == 0) return base;
    const std::uint64_t room = base.space->max_offset() - base.offset;
    return Address{base.space, static_cast<std::uint64_t>(length - 1) > room ? base.space->max_offset() : base.offset + static_cast<std::uint64_t>(length - 1)};
  }
};

std::int64_t file_and_line(std::int64_t file, std::int64_t line) { return (file << 32) | line; }

/// isLessOrEqualInSameSpace and isLessInSameSpace.
bool at_most(Address a, Address b) { return a.space == b.space && a.offset <= b.offset; }
bool below(Address a, Address b) { return a.space == b.space && a.offset < b.offset; }

/// Address.addNoWrap, of a positive displacement in a memory space.
Result<Address> add_no_wrap(Address a, std::uint64_t d) {
  if (d == 0) return a;
  const std::uint64_t max = a.space->max_offset();
  if (max != std::numeric_limits<std::uint64_t>::max() && d > max + 1) {
    return fail(Errc::InvalidArgument, "Address Overflow in add: " + program::ghidra_address_string(a) + std::format(" + 0x{:x}", d));
  }
  const std::uint64_t result = a.offset + d;
  if (result > max || result < a.offset) return fail(Errc::InvalidArgument, "Address Overflow in add: " + program::ghidra_address_string(a) + std::format(" 0x{:x}", d));
  return Address{a.space, result};
}

/// AddressIndexPrimaryKeyIterator over SourceMap's base addresses, from an address, forward or
/// back: the records of its space in address order, those at one address in key order. What's in
/// other spaces never matters to the walks that go back, so they stay in the one space.
class Walk {
 public:
  Walk(db::Writer& writer, const program::Program& program, Address from, bool forward)
      : writer_(writer), program_(program), forward_(forward), ranges_(program.address_map().key_ranges(from.space)) {
    if (forward_) {
      // The first range that reaches `from`, starting there if it holds it.
      while (range_ < ranges_.size() && last_of(ranges_[range_]) < from.offset) ++range_;
      if (range_ < ranges_.size() && ranges_[range_].first <= from.offset) value_ = ranges_[range_].first_key + static_cast<std::int64_t>(from.offset - ranges_[range_].first);
    } else {
      // The last range that starts at or before `from`, ending there if it holds it.
      range_ = ranges_.size();
      while (range_ > 0 && ranges_[range_ - 1].first > from.offset) --range_;
      if (range_ > 0) {
        --range_;
        value_ = from.offset <= last_of(ranges_[range_]) ? ranges_[range_].first_key + static_cast<std::int64_t>(from.offset - ranges_[range_].first)
                                                         : ranges_[range_].last_key;
      } else {
        range_ = ranges_.size();
      }
    }
    if (range_ < ranges_.size() && !value_) value_ = forward_ ? ranges_[range_].first_key : ranges_[range_].last_key;
  }

  /// The next record, or none past the last.
  Result<std::optional<Entry>> next() {
    while (range_ < ranges_.size()) {
      const program::AddressMap::KeyRange& r = ranges_[range_];
      auto found = writer_.index_next(kSourceMap, kBase, long_value(*value_), key_, forward_);
      if (!found) return std::unexpected(found.error());
      if (*found && (*found)->first.integer >= r.first_key && (*found)->first.integer <= r.last_key) {
        value_ = (*found)->first.integer;
        key_ = (*found)->second;
        auto record = writer_.get(kSourceMap, *key_);
        if (!record) return std::unexpected(record.error());
        if (!*record) continue;
        const Record& row = **record;
        return Entry{row.key.integer, row.values[kFileAndLine].integer, program_.decode(row.values[kBase].integer), row.values[kLength].integer};
      }
      // On to the next range, from its near end.
      key_.reset();
      if (forward_) {
        if (++range_ < ranges_.size()) value_ = ranges_[range_].first_key;
      } else {
        if (range_ == 0) break;
        value_ = ranges_[--range_].last_key;
      }
    }
    return std::optional<Entry>{};
  }

 private:
  static std::uint64_t last_of(const program::AddressMap::KeyRange& r) { return r.first + static_cast<std::uint64_t>(r.last_key - r.first_key); }

  db::Writer& writer_;
  const program::Program& program_;
  bool forward_;
  std::vector<program::AddressMap::KeyRange> ranges_;
  std::size_t range_ = 0;
  std::optional<std::int64_t> value_;
  std::optional<db::Value> key_;
};

}  // namespace

Result<std::optional<std::int64_t>> Editor::source_file_key(const SourceFile& file) {
  if (writer_->find_table(kSourceFiles) == nullptr) return std::optional<std::int64_t>{};
  auto keys = writer_->keys_where(kSourceFiles, kPath, string_value(file.path));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto row = writer_->get(kSourceFiles, key);
    if (!row) return std::unexpected(row.error());
    if (!*row) continue;
    const auto& v = (**row).values;
    if (v[kIdType].integer == file.id_type && v[kIdentifier].bytes == file.identifier) return std::optional<std::int64_t>{key.integer};
  }
  return std::optional<std::int64_t>{};
}

Result<bool> Editor::add_source_file(const SourceFile& file) {
  auto known = source_file_key(file);
  if (!known) return std::unexpected(known.error());
  if (*known) return false;
  if (writer_->find_table(kSourceFiles) == nullptr) {
    auto made = writer_->create_table(kSourceFiles, long_keyed({{"Path", FieldKind::String}, {"IdType", FieldKind::Byte}, {"Identifier", FieldKind::Binary}}, kPath),
                                      {kPath});
    if (!made) return std::unexpected(made.error());
  }
  auto key = writer_->next_key(kSourceFiles);
  if (!key) return std::unexpected(key.error());
  Record r;
  r.key = long_value(*key);
  r.values = {string_value(file.path), byte_value(file.id_type), binary_value(file.identifier)};
  if (auto w = writer_->put(kSourceFiles, r); !w) return std::unexpected(w.error());
  return true;
}

Result<bool> Editor::remove_source_file(const SourceFile& file) {
  auto key = source_file_key(file);
  if (!key) return std::unexpected(key.error());
  if (!*key) return false;
  // getRecordsForSourceFile(key, 0, Integer.MAX_VALUE): its entries, through the file-and-line index.
  if (writer_->find_table(kSourceMap) != nullptr) {
    std::vector<db::Value> entries;
    std::optional<db::Value> at;
    for (std::int64_t value = file_and_line(**key, 0);;) {
      auto found = writer_->index_next(kSourceMap, kFileAndLine, long_value(value), at, true);
      if (!found) return std::unexpected(found.error());
      if (!*found || (*found)->first.integer > file_and_line(**key, std::numeric_limits<std::int32_t>::max())) break;
      value = (*found)->first.integer;
      at = (*found)->second;
      entries.push_back((*found)->second);
    }
    for (const db::Value& entry : entries) {
      if (auto gone = writer_->erase(kSourceMap, entry); !gone) return std::unexpected(gone.error());
    }
  }
  if (auto gone = writer_->erase(kSourceFiles, long_value(**key)); !gone) return std::unexpected(gone.error());
  return true;
}

bool is_address_out_of_bounds(const Error& error) {
  return error.code == Errc::InvalidArgument && (error.message.ends_with(" is not in a defined memory block") || error.message.ends_with(" spans undefined memory"));
}

Result<void> Editor::add_source_map_entry(const SourceFile& file, std::int64_t line, Address base, std::int64_t length) {
  if (line < 0) return fail(Errc::InvalidArgument, "lineNumber cannot be negative");
  if (line > std::numeric_limits<std::int32_t>::max()) return fail(Errc::InvalidArgument, "lineNumber is more than an int holds");
  if (length < 0) return fail(Errc::InvalidArgument, "length cannot be negative");
  const program::MemoryBlock* block = program_->block_at(base);
  if (block == nullptr) return fail(Errc::InvalidArgument, program::ghidra_address_string(base) + " is not in a defined memory block");
  auto file_key = source_file_key(file);
  if (!file_key) return std::unexpected(file_key.error());
  if (!*file_key) return fail(Errc::InvalidArgument, file.str() + " not associated with program");
  const std::int64_t wanted = file_and_line(**file_key, line);
  const auto add = [&]() -> Result<void> {
    if (writer_->find_table(kSourceMap) == nullptr) {
      auto made = writer_->create_table(kSourceMap, long_keyed({{"fileAndLine", FieldKind::Long}, {"baseAddress", FieldKind::Long}, {"length", FieldKind::Long}}),
                                        {kFileAndLine, kBase});
      if (!made) return made;
    }
    auto key = writer_->next_key(kSourceMap);
    if (!key) return std::unexpected(key.error());
    auto at = address_key(base);
    if (!at) return std::unexpected(at.error());
    Record r;
    r.key = long_value(*key);
    r.values = {long_value(wanted), long_value(*at), long_value(length)};
    return writer_->put(kSourceMap, r);
  };
  if (length == 0) {
    // addZeroLengthEntry: one of no length at the address, unless it's there.
    if (writer_->find_table(kSourceMap) != nullptr) {
      Walk walk(*writer_, *program_, base, true);
      for (;;) {
        auto e = walk.next();
        if (!e) return std::unexpected(e.error());
        if (!*e || (*e)->base != base) break;
        if ((*e)->length == 0 && (*e)->file_and_line == wanted) return {};
      }
    }
    return add();
  }
  auto end = add_no_wrap(base, static_cast<std::uint64_t>(length - 1));
  if (!end) return std::unexpected(end.error());
  // Memory.contains(base, end): one block or those after it, with no gap.
  for (const program::MemoryBlock* in = block; in->start.offset + (in->length - 1) < end->offset;) {
    in = program_->block_at(Address{base.space, in->start.offset + in->length});
    if (in == nullptr) {
      return fail(Errc::InvalidArgument, program::ghidra_address_string(base) + "," + program::ghidra_address_string(*end) + " spans undefined memory");
    }
  }
  if (writer_->find_table(kSourceMap) != nullptr) {
    // Back from the end: the entries that might overlap.
    const auto shown = [&](const Entry& e) -> Result<std::string> {
      std::string file_text;
      if (auto row = writer_->get(kSourceFiles, long_value(e.file())); !row) {
        return std::unexpected(row.error());
      } else if (*row) {
        SourceFile f;
        f.path = (**row).values[kPath].bytes;
        f.id_type = static_cast<int>((**row).values[kIdType].integer);
        f.identifier = (**row).values[kIdentifier].bytes;
        file_text = f.str();
      }
      // SourceMapEntryDB.toString.
      return file_text + ":" + std::to_string(e.line()) + " @ " + program::ghidra_address_string(e.base) + " (" + std::to_string(e.length) + ")";
    };
    Walk walk(*writer_, *program_, *end, false);
    for (;;) {
      auto found = walk.next();
      if (!found) return std::unexpected(found.error());
      if (!*found) break;
      const Entry& e = **found;
      if (e.length == 0) continue;
      if (e.base == base) {
        if (e.length != length) return fail(Errc::InvalidArgument, "new entry must have the same length as existing entry");
        if (e.file_and_line == wanted) return {};
        continue;
      }
      if (at_most(base, e.base) || (at_most(e.base, base) && e.end().offset >= base.offset)) {
        auto text = shown(e);
        if (!text) return std::unexpected(text.error());
        return fail(Errc::InvalidArgument, "new entry would overlap entry " + *text);
      }
      break;
    }
  }
  return add();
}

Result<bool> Editor::remove_source_map_entry(const SourceFile& file, std::int64_t line, Address base, std::int64_t length) {
  if (writer_->find_table(kSourceMap) == nullptr) return false;
  // Forward from the base: its space's entries, then those of the memory spaces after it.
  std::vector<const program::AddressSpace*> spaces;
  for (const auto& space : program_->addresses().spaces()) {
    if (space->is_memory() && program::compare_spaces(*space, *base.space) >= 0) spaces.push_back(space.get());
  }
  std::ranges::sort(spaces, [](const program::AddressSpace* a, const program::AddressSpace* b) { return program::compare_spaces(*a, *b) < 0; });
  std::optional<std::int64_t> file_key;
  bool looked = false;
  for (const program::AddressSpace* space : spaces) {
    Walk walk(*writer_, *program_, space == base.space ? base : Address{space, 0}, true);
    for (;;) {
      auto found = walk.next();
      if (!found) return std::unexpected(found.error());
      if (!*found) break;
      const Entry& e = **found;
      if (e.length != length || e.line() != line) continue;
      if (!looked) {
        auto key = source_file_key(file);
        if (!key) return std::unexpected(key.error());
        file_key = *key;
        looked = true;
      }
      if (!file_key || e.file() != *file_key) continue;
      auto gone = writer_->erase(kSourceMap, long_value(e.key));
      if (!gone) return std::unexpected(gone.error());
      return true;
    }
  }
  return false;
}

Result<void> Editor::transfer_source_map_entries(const SourceFile& from, const SourceFile& to) {
  auto from_key = source_file_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  if (!*from_key) return fail(Errc::InvalidArgument, from.str() + " is not associated with program");
  auto to_key = source_file_key(to);
  if (!to_key) return std::unexpected(to_key.error());
  if (!*to_key) return fail(Errc::InvalidArgument, to.str() + " is not associated with program");
  if (from.same(to) || writer_->find_table(kSourceMap) == nullptr) return {};
  // getSourceMapEntries(source, 0, Integer.MAX_VALUE), sorted: by line, base, then length.
  std::vector<Entry> entries;
  std::optional<db::Value> at;
  for (std::int64_t value = file_and_line(**from_key, 0);;) {
    auto found = writer_->index_next(kSourceMap, kFileAndLine, long_value(value), at, true);
    if (!found) return std::unexpected(found.error());
    if (!*found || (*found)->first.integer > file_and_line(**from_key, std::numeric_limits<std::int32_t>::max())) break;
    value = (*found)->first.integer;
    at = (*found)->second;
    auto row = writer_->get(kSourceMap, (*found)->second);
    if (!row) return std::unexpected(row.error());
    if (!*row) continue;
    const auto& v = (**row).values;
    entries.push_back(Entry{(**row).key.integer, v[kFileAndLine].integer, program_->decode(v[kBase].integer), v[kLength].integer});
  }
  std::ranges::stable_sort(entries, [](const Entry& a, const Entry& b) {
    if (a.line() != b.line()) return a.line() < b.line();
    if (a.base != b.base) return a.base < b.base;
    return static_cast<std::uint64_t>(a.length) < static_cast<std::uint64_t>(b.length);
  });
  for (const Entry& e : entries) {
    if (auto r = add_source_map_entry(to, e.line(), e.base, e.length); !r) return r;
    auto gone = remove_source_map_entry(from, e.line(), e.base, e.length);
    if (!gone) return std::unexpected(gone.error());
  }
  return {};
}

Result<void> Editor::delete_source_map(Address first, Address last) {
  if (writer_->find_table(kSourceMap) == nullptr) return {};
  std::vector<std::tuple<std::int64_t, Address, std::int64_t>> pieces;  // fileAndLine, base, length
  Walk walk(*writer_, *program_, last, false);
  for (;;) {
    auto found = walk.next();
    if (!found) return std::unexpected(found.error());
    if (!*found) break;
    const Entry& e = **found;
    if (e.length == 0) {
      if (at_most(first, e.base) && at_most(e.base, last)) {
        if (auto gone = writer_->erase(kSourceMap, long_value(e.key)); !gone) return std::unexpected(gone.error());
      }
      continue;
    }
    const Address end = e.end();
    if (!(at_most(first, end) && at_most(e.base, last))) break;
    if (below(e.base, first)) pieces.emplace_back(e.file_and_line, e.base, static_cast<std::int64_t>(first.offset - e.base.offset));
    if (below(last, end)) pieces.emplace_back(e.file_and_line, Address{last.space, last.offset + 1}, static_cast<std::int64_t>(end.offset - last.offset));
    if (auto gone = writer_->erase(kSourceMap, long_value(e.key)); !gone) return std::unexpected(gone.error());
  }
  for (const auto& [fl, base, length] : pieces) {
    auto key = writer_->next_key(kSourceMap);
    if (!key) return std::unexpected(key.error());
    auto at = address_key(base);
    if (!at) return std::unexpected(at.error());
    Record r;
    r.key = long_value(*key);
    r.values = {long_value(fl), long_value(*at), long_value(length)};
    if (auto w = writer_->put(kSourceMap, r); !w) return w;
  }
  return {};
}

Result<void> Editor::move_source_map(Address from, Address to, std::uint64_t length) {
  if (length == 0 || writer_->find_table(kSourceMap) == nullptr) return {};
  auto last = add_no_wrap(from, length - 1);
  if (!last) return std::unexpected(last.error());
  // Entries over the range's edges are cut there, so what's within moves whole.
  std::vector<std::tuple<std::int64_t, Address, std::int64_t>> pieces;  // fileAndLine, base, length
  Walk walk(*writer_, *program_, *last, false);
  for (;;) {
    auto found = walk.next();
    if (!found) return std::unexpected(found.error());
    if (!*found) break;
    const Entry& e = **found;
    if (e.length == 0) continue;
    const Address end = e.end();
    if (!(at_most(from, end) && at_most(e.base, *last))) break;
    const bool before = below(e.base, from), after = below(*last, end);
    if (!before && !after) continue;
    const Address middle = before ? from : e.base;
    if (before) pieces.emplace_back(e.file_and_line, e.base, static_cast<std::int64_t>(from.offset - e.base.offset));
    pieces.emplace_back(e.file_and_line, middle, static_cast<std::int64_t>((after ? last->offset : end.offset) - middle.offset + 1));
    if (after) pieces.emplace_back(e.file_and_line, Address{last->space, last->offset + 1}, static_cast<std::int64_t>(end.offset - last->offset));
    if (auto gone = writer_->erase(kSourceMap, long_value(e.key)); !gone) return std::unexpected(gone.error());
  }
  for (const auto& [fl, base, piece] : pieces) {
    auto key = writer_->next_key(kSourceMap);
    if (!key) return std::unexpected(key.error());
    auto at = address_key(base);
    if (!at) return std::unexpected(at.error());
    Record r;
    r.key = long_value(*key);
    r.values = {long_value(fl), long_value(*at), long_value(piece)};
    if (auto w = writer_->put(kSourceMap, r); !w) return w;
  }
  // DatabaseTableUtils.updateIndexedAddressField: in address order, from the end that's moving
  // away from where it goes, so new address segments come in the order Java asks for them.
  std::vector<Entry> moving;
  Walk within(*writer_, *program_, from > to ? from : *last, from > to);
  for (;;) {
    auto found = within.next();
    if (!found) return std::unexpected(found.error());
    if (!*found || (*found)->base < from || *last < (*found)->base) break;
    moving.push_back(**found);
  }
  for (const Entry& e : moving) {
    auto row = writer_->get(kSourceMap, long_value(e.key));
    if (!row) return std::unexpected(row.error());
    if (!*row) continue;
    Record r = **row;
    auto at = address_key(Address{to.space, to.offset + (e.base.offset - from.offset)});
    if (!at) return std::unexpected(at.error());
    r.values[kBase] = long_value(*at);
    if (auto w = writer_->put(kSourceMap, r); !w) return w;
  }
  return {};
}

}  // namespace geryon::edit
