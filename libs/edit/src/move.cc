#include <algorithm>
#include <set>

#include "geryon/edit/editor.hh"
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

namespace {

constexpr std::string_view kBlocks = "Memory Blocks", kRangeMapPrefix = "Range Map - ", kPropertyPrefix = "Property Map - ";
constexpr std::size_t kBlockStart = 4;
constexpr int kLabelHistoryAddress = 0;

bool within(Address a, Address from, std::uint64_t length) { return a.space == from.space && a.offset >= from.offset && a.offset - from.offset < length; }

Address moved(Address a, Address from, Address to) { return {to.space, to.offset + (a.offset - from.offset)}; }

}  // namespace

// DatabaseTableUtils.updateAddressKey.
Result<void> Editor::move_keys(std::string_view table, Address from, Address to, std::uint64_t length) {
  if (writer_->find_table(table) == nullptr) return {};
  std::vector<Record> rows;
  if (auto r = writer_->scan(table, [&](const Record& row) {
        if (within(program_->decode(row.key.integer), from, length)) rows.push_back(row);
        return true;
      });
      !r) {
    return r;
  }
  for (const Record& row : rows) {
    auto gone = writer_->erase(table, row.key);
    if (!gone) return std::unexpected(gone.error());
  }
  for (Record& row : rows) {
    auto key = address_key(moved(program_->decode(row.key.integer), from, to));
    if (!key) return std::unexpected(key.error());
    row.key = long_value(*key);
    if (auto w = writer_->put(table, row); !w) return w;
  }
  return {};
}

// DatabaseTableUtils.updateIndexedAddressField.
Result<void> Editor::move_column(std::string_view table, int column, Address from, Address to, std::uint64_t length) {
  if (writer_->find_table(table) == nullptr) return {};
  std::vector<Record> rows;
  const auto c = static_cast<std::size_t>(column);
  if (auto r = writer_->scan(table, [&](const Record& row) {
        if (within(program_->decode(row.values[c].integer), from, length)) rows.push_back(row);
        return true;
      });
      !r) {
    return r;
  }
  for (Record& row : rows) {
    auto key = address_key(moved(program_->decode(row.values[c].integer), from, to));
    if (!key) return std::unexpected(key.error());
    row.values[c] = long_value(*key);
    if (auto w = writer_->put(table, row); !w) return w;
  }
  return {};
}

// SymbolManager.moveAddressRange.
Result<void> Editor::move_symbols(Address from, Address to, std::uint64_t length, const listing::ListingModel& model) {
  std::set<Address> addresses;
  for (const program::Symbol& s : model.symbols().all()) {
    if (s.address.valid() && within(s.address, from, length)) addresses.insert(s.address);
  }
  std::vector<Address> order(addresses.begin(), addresses.end());
  if (to > from) std::ranges::reverse(order);
  std::set<std::int64_t> fixups;  // address keys
  for (const Address& old_address : order) {
    auto old_key = address_key(old_address);
    if (!old_key) return std::unexpected(old_key.error());
    auto here = symbols_at(*old_key);
    if (!here) return std::unexpected(here.error());
    const Address new_address = moved(old_address, from, to);
    auto new_key = address_key(new_address);
    if (!new_key) return std::unexpected(new_key.error());
    for (Record s : *here) {
      fixups.insert(*old_key);
      fixups.insert(*new_key);
      const bool pinned = (s.values[kFlags].integer & kPinnedFlag) != 0;
      const bool function = s.values[kType].integer == function_type_;
      if (pinned && !function) continue;  // a pinned label stays
      const auto place = [&](Record& r, bool pin) {
        // moveLowLevel means to keep a primary one primary, but its test is always true, so
        // whatever moves is primary until fixupPrimarySymbols has looked.
        r.values[kAddress] = long_value(*new_key);
        r.values[kPrimary] = long_value(*new_key);
        r.values[kFlags] = byte_value((static_cast<int>(r.values[kFlags].integer) & ~kPinnedFlag) | (pin ? kPinnedFlag : 0));
      };
      if (!pinned) {
        // deleteMatchingSymbolAndCheckPinnedStatus.
        bool pin = false;
        auto there = symbols_at(*new_key);
        if (!there) return std::unexpected(there.error());
        for (const Record& other : *there) {
          if (other.key.integer == s.key.integer || symbol_name(other) != symbol_name(s) || other.values[kParent].integer != s.values[kParent].integer) continue;
          pin = (other.values[kFlags].integer & kPinnedFlag) != 0;
          if (auto gone = remove_symbol(other.key.integer); !gone) return std::unexpected(gone.error());
        }
        place(s, pin);
        if (auto w = write_symbol(s); !w) return w;
        // moveLabelHistory.
        if (auto r = move_column(kLabelHistory, kLabelHistoryAddress, old_address, new_address, 1); !r) return r;
        continue;
      }
      // A pinned function's name stays behind as a pinned label, and it takes what was there.
      const std::string name = symbol_name(s);
      const std::int64_t parent = s.values[kParent].integer;
      const int source = source_of(s);
      std::string new_name;
      std::int64_t new_parent = kGlobalNamespace;
      int new_source = default_source_;
      bool new_pinned = false;
      auto there = symbols_at(*new_key);
      if (!there) return std::unexpected(there.error());
      if (!there->empty() && is_primary(there->front())) {
        const Record& primary = there->front();
        new_name = symbol_name(primary);
        new_parent = primary.values[kParent].integer;
        new_source = source_of(primary);
        new_pinned = (primary.values[kFlags].integer & kPinnedFlag) != 0;
        if (auto gone = remove_symbol(primary.key.integer); !gone) return std::unexpected(gone.error());
      }
      place(s, new_pinned);
      s.values[kName] = string_value(new_name);
      s.values[kParent] = long_value(new_parent);
      s.values[kFlags].integer = (s.values[kFlags].integer & ~(kSourceLowBits | kSourceHighBit)) | (new_source & kSourceLowBits) | ((new_source & 0x4) != 0 ? kSourceHighBit : 0);
      if (auto w = write_symbol(s); !w) return w;
      auto label = create_label(old_address, name, parent, source);
      if (!label) return std::unexpected(label.error());
      auto made = symbol(*label);
      if (!made) return std::unexpected(made.error());
      made->values[kFlags] = byte_value(static_cast<int>(made->values[kFlags].integer) | kPinnedFlag);
      if (auto w = write_symbol(*made); !w) return w;
    }
  }
  return fix_primary_symbols(fixups);
}

// SymbolManager.fixupPrimarySymbols.
Result<void> Editor::fix_primary_symbols(const std::set<std::int64_t>& keys) {
  for (const std::int64_t key : keys) {
    auto here = symbols_at(key);
    if (!here) return std::unexpected(here.error());
    if (here->empty()) continue;
    const auto primaries = std::ranges::count_if(*here, [&](const Record& r) { return is_primary(r); });
    if (is_primary(here->front()) && primaries == 1) continue;
    for (Record& r : *here) {
      if (r.values[kType].integer != label_type_ || r.values[kPrimary].null) continue;
      r.values[kPrimary] = null_of(db::FieldKind::Long);
      if (auto w = write_symbol(r); !w) return w;
    }
    Record* best = &here->front();
    for (Record& r : *here) {
      if (r.values[kType].integer == function_type_) {
        best = &r;
        break;
      }
    }
    if (auto made = make_primary(*best); !made) return std::unexpected(made.error());
  }
  return {};
}

Result<void> Editor::move_range(Address from, Address to, std::uint64_t length, listing::ListingModel& model) {
  program::InstructionReader& reader = model.instruction_reader();
  // SourceFileManagerDB, the last manager.
  if (auto r = move_source_map(from, to, length); !r) return r;
  // TreeManager, the context, namespaces and what's colored are all range maps.
  std::vector<std::pair<std::string, db::FieldKind>> maps;
  for (const db::TableInfo& t : writer_->tables()) {
    if (!t.is_index() && t.name.starts_with(kRangeMapPrefix) && t.schema.columns.size() == 2) maps.emplace_back(t.name.substr(kRangeMapPrefix.size()), t.schema.columns[1].type.kind);
  }
  for (const auto& [name, kind] : maps) {
    detail::RangeMap map(*writer_, *program_, name, kind, false, [this](Address a) { return address_key(a); });
    if (auto r = map.move(from, to, length); !r) return r;
  }
  std::vector<std::int64_t> trees;
  if (auto scanned = writer_->scan("Trees", [&](const Record& r) {
        trees.push_back(r.key.integer);
        return true;
      });
      !scanned) {
    return scanned;
  }
  for (const std::int64_t tree : trees) {
    if (auto r = bump_tree(tree); !r) return r;
  }
  // DBPropertyMapManager.
  std::vector<std::string> properties;
  if (writer_->find_table("Properties") != nullptr) {
    if (auto r = writer_->scan("Properties", [&](const Record& row) {
          properties.push_back(row.key.bytes);
          return true;
        });
        !r) {
      return r;
    }
  }
  for (const std::string& name : properties) {
    if (auto r = move_keys(std::string(kPropertyPrefix) + name, from, to, length); !r) return r;
  }
  // BookmarkDBManager, EquateManager and the instance settings.
  std::vector<std::string> bookmarks;
  for (const db::TableInfo& t : writer_->tables()) {
    if (!t.is_index() && t.name.starts_with("Bookmarks")) bookmarks.push_back(t.name);
  }
  for (const std::string& table : bookmarks) {
    if (auto r = move_column(table, kBookmarkAddress, from, to, length); !r) return r;
  }
  if (auto r = move_column("Equate References", 1, from, to, length); !r) return r;
  if (auto r = move_column("Instance Settings", 0, from, to, length); !r) return r;
  if (auto r = move_references(from, to, length, model); !r) return r;
  if (auto r = move_symbols(from, to, length, model); !r) return r;
  // CodeManager.moveDefinedCodeUnits, then the default references from where it all is now.
  for (const std::string_view table : {std::string_view("Property Map - Lengths"), std::string_view("Instructions"), std::string_view("Data"), std::string_view("Comments")}) {
    if (auto r = move_keys(table, from, to, length); !r) return r;
  }
  reader.set_moved(program::InstructionReader::Moved{from, to, length});
  const auto done = [&]() -> Result<void> {
    if (auto r = add_moved_references(from, to, length, model); !r) return r;
    std::vector<Record> data;
    if (auto r = writer_->scan("Data", [&](const Record& row) {
          if (within(program_->decode(row.key.integer), to, length)) data.push_back(row);
          return true;
        });
        !r) {
      return r;
    }
    for (const Record& row : data) {
      if (auto r = add_data_references(program_->decode(row.key.integer), TypeSpec::stored(row.values[0].integer), model); !r) return r;
    }
    return {};
  }();
  reader.set_moved(std::nullopt);
  return done;
}

Result<void> Editor::move_block(std::string_view name, Address to, listing::ListingModel& model) {
  const MemoryBlock* block = block_named(name);
  if (block == nullptr) return fail(Errc::NotFound, "no memory block " + std::string(name));
  if (block->start.space->is_overlay() && block->start.space->type == program::SpaceType::Other) return fail(Errc::InvalidArgument, "OTHER overlay blocks cannot be moved");
  const Address from = block->start;
  const std::uint64_t length = block->length;
  if (to.space->max_offset() - to.offset < length - 1) return fail(Errc::InvalidArgument, "Block extends beyond the end of its address space");
  for (const MemoryBlock& other : program_->blocks()) {
    if (&other == block || other.start.space != to.space) continue;
    if (other.start.offset < to.offset + length && to.offset <= other.end().offset) return fail(Errc::InvalidArgument, "Block move conflicts with another existing memory block");
  }
  auto row = writer_->get(kBlocks, long_value(block->id));
  if (!row) return std::unexpected(row.error());
  auto key = address_key(to);
  if (!key) return std::unexpected(key.error());
  Record r = **row;
  r.values[kBlockStart] = long_value(*key);
  if (auto w = writer_->put(kBlocks, r); !w) return w;
  return move_range(from, to, length, model);
}

}  // namespace geryon::edit
