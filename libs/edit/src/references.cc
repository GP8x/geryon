// References (ReferenceDBManager, RefListV0, BigRefListV0). Each reference is in two lists: the
// FROM REFS list of where it's from and, unless it's to a stack or register location, the TO REFS
// list of where it goes. Lists are kept in the order references were added.

#include <algorithm>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/program/references.hh"
#include "geryon/program/address.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;

namespace {

constexpr std::string_view kFromRefs = "FROM REFS";
constexpr int kRefCount = 0, kRefData = 1, kRefLevel = 2;
constexpr int kBaseRefSize = 11;
constexpr int kPrimaryRef = 0x02, kOffset = 0x04, kHasSymbol = 0x08, kShift = 0x10;
constexpr std::size_t kBigThreshold = 1700;  // RefList.BIG_REFLIST_THRESHOLD
constexpr std::int64_t kExtFromAddress = -2;  // AddressMapDB.EXT_FROM_ADDRESS_LONG
// SymbolUtilities' levels.
constexpr int kDataLevel = 1, kLabelLevel = 2, kCallLevel = 3, kExternalLevel = 5;

struct Entry {
  std::int64_t address = 0;  ///< the other end
  int flags = 0;
  int type = 0;
  int op = 0;
  std::int64_t symbol = -1;
  std::int64_t offset = 0;
  std::int64_t row = -1;  ///< a long list's record
};

void put_long(std::string& out, std::int64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<char>(static_cast<std::uint64_t>(v) >> shift));
}

std::int64_t get_long(const std::string& in, std::size_t at) {
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < 8; ++i) v = (v << 8) | static_cast<unsigned char>(in[at + i]);
  return static_cast<std::int64_t>(v);
}

std::string encode(const std::vector<Entry>& entries) {
  std::string out;
  out.reserve(entries.size() * kBaseRefSize);
  for (const Entry& e : entries) {
    put_long(out, e.address);
    out.push_back(static_cast<char>(e.flags));
    out.push_back(static_cast<char>(e.type));
    out.push_back(static_cast<char>(e.op));
    if ((e.flags & kHasSymbol) != 0) put_long(out, e.symbol);
    if ((e.flags & (kOffset | kShift)) != 0) put_long(out, e.offset);
  }
  return out;
}

std::vector<Entry> decode(const std::string& data, std::int64_t count) {
  std::vector<Entry> out;
  std::size_t at = 0;
  for (std::int64_t i = 0; i < count && at + kBaseRefSize <= data.size(); ++i) {
    Entry e;
    e.address = get_long(data, at);
    e.flags = static_cast<unsigned char>(data[at + 8]);
    e.type = static_cast<signed char>(data[at + 9]);
    e.op = static_cast<signed char>(data[at + 10]);
    at += kBaseRefSize;
    if ((e.flags & kHasSymbol) != 0) {
      e.symbol = get_long(data, at);
      at += 8;
    }
    if ((e.flags & (kOffset | kShift)) != 0) {
      e.offset = get_long(data, at);
      at += 8;
    }
    out.push_back(e);
  }
  return out;
}

// RefListFlagsV0: DEFAULT and ANALYSIS swap places.
int source_flags(int source, int default_source, int analysis_source) {
  const int id = source == default_source ? 0 : source == analysis_source ? 2 : source;
  return (id & 1) | ((id >> 1) << 5);
}

std::string big_table(bool from, std::int64_t key) {
  char name[48];
  std::snprintf(name, sizeof name, "%sBigRefList_%llx", from ? "From" : "", static_cast<unsigned long long>(key));
  return name;
}

db::Schema big_schema() {
  db::Schema s;
  s.version = 1;
  s.key_name = "RefID";
  const auto column = [&](const char* name, FieldKind kind) {
    db::Column c;
    c.name = name;
    c.type.kind = kind;
    c.type.code = static_cast<std::uint8_t>(kind);
    s.columns.push_back(std::move(c));
  };
  column("Address", FieldKind::Long);
  column("Flags", FieldKind::Byte);
  column("Type", FieldKind::Byte);
  column("OpIndex", FieldKind::Byte);
  column("SymbolID", FieldKind::Long);
  column("Offset", FieldKind::Long);
  return s;
}

}  // namespace

/// One address's list of references, as the transaction sees it.
struct Editor::RefList {
  bool from = false;
  std::int64_t key = 0;
  bool exists = false;
  bool big = false;
  int level = -1;
  std::vector<Entry> entries;
};

int Editor::ref_type(std::string_view name) const { return compat::Profile::lookup((*profile_).ref_types, name).value_or(-2); }

int Editor::ref_level(int type) const {
  if (type == ref_external_) return kExternalLevel;
  const bool call = std::ranges::find(ref_calls_, type) != ref_calls_.end();
  if (call) return kCallLevel;
  if (type >= 100 || type == ref_indirection_) return kDataLevel;
  return kLabelLevel;
}

Result<std::unique_ptr<Editor::RefList>> Editor::read_refs(bool from, std::int64_t key) {
  auto list = std::make_unique<RefList>();
  list->from = from;
  list->key = key;
  const std::string_view table = from ? kFromRefs : kToRefs;
  if (writer_->find_table(table) == nullptr) return list;
  auto rec = writer_->get(table, long_value(key));
  if (!rec) return std::unexpected(rec.error());
  if (!rec->has_value()) return list;
  list->exists = true;
  const db::Record& r = **rec;
  if (!from) list->level = static_cast<int>(r.values.at(kRefLevel).integer);
  if (r.values.at(kRefData).null) {
    list->big = true;
    auto scanned = writer_->scan(big_table(from, key), [&](const Record& row) {
      Entry e;
      e.row = row.key.integer;
      e.address = row.values.at(0).integer;
      e.flags = static_cast<int>(row.values.at(1).integer) & 0xff;
      e.type = static_cast<int>(row.values.at(2).integer);
      e.op = static_cast<int>(row.values.at(3).integer);
      e.symbol = row.values.at(4).integer;
      e.offset = row.values.at(5).integer;
      list->entries.push_back(e);
      return true;
    });
    if (!scanned) return std::unexpected(scanned.error());
    return list;
  }
  list->entries = decode(r.values.at(kRefData).bytes, r.values.at(kRefCount).integer);
  return list;
}

Result<void> Editor::write_refs(RefList& list) {
  const std::string_view table = list.from ? kFromRefs : kToRefs;
  if (list.entries.empty()) {
    if (list.big) {
      if (auto r = writer_->delete_table(big_table(list.from, list.key)); !r) return r;
    }
    if (list.exists) {
      if (auto r = writer_->erase(table, long_value(list.key)); !r) return std::unexpected(r.error());
    }
    list.exists = false;
    list.big = false;
    list.level = -1;
    return {};
  }
  Record r;
  r.key = long_value(list.key);
  r.values.push_back(int_value(static_cast<std::int32_t>(list.entries.size())));
  if (list.big) {
    r.values.push_back(null_of(FieldKind::Binary));
  } else {
    r.values.push_back(binary_value(encode(list.entries)));
  }
  if (!list.from) r.values.push_back(byte_value(list.level));
  list.exists = true;
  return writer_->put(table, r);
}

// A long list's records follow the entries: new ones are added, gone ones removed.
Result<void> Editor::write_ref_rows(RefList& list, const std::vector<std::int64_t>& gone) {
  const std::string name = big_table(list.from, list.key);
  for (const std::int64_t row : gone) {
    auto r = writer_->erase(name, long_value(row));
    if (!r) return std::unexpected(r.error());
  }
  for (Entry& e : list.entries) {
    const bool fresh = e.row < 0;
    if (fresh) {
      auto next = writer_->next_key(name);
      if (!next) return std::unexpected(next.error());
      e.row = std::max<std::int64_t>(*next, 0);
    }
    Record r;
    r.key = long_value(e.row);
    r.values = {long_value(e.address), byte_value(e.flags), byte_value(e.type), byte_value(e.op), long_value(e.symbol), long_value(e.offset)};
    if (auto w = writer_->put(name, r); !w) return w;
  }
  return {};
}

Result<void> Editor::save_refs(RefList& list, const std::vector<std::int64_t>& gone) {
  if (!list.from) {
    list.level = -1;
    for (const Entry& e : list.entries) list.level = std::max(list.level, ref_level(e.type));
  }
  if (list.big && !list.entries.empty()) {
    if (auto r = write_ref_rows(list, gone); !r) return r;
  }
  return write_refs(list);
}

// RefList.checkRefListSize.
Result<void> Editor::make_room_for_ref(RefList& list) {
  if (list.big || !list.exists || list.entries.size() + 1 < kBigThreshold) return {};
  const std::string name = big_table(list.from, list.key);
  if (auto r = writer_->create_table(name, big_schema(), {0}); !r) return r;
  list.big = true;
  for (Entry& e : list.entries) e.row = -1;
  return write_ref_rows(list, {});
}

Result<std::int64_t> Editor::reference_key(Address address) {
  if (!address.valid()) return kExtFromAddress;
  return address_key(address);
}

Result<void> Editor::add_ref(Address from, Address to, int type, int source, int op, bool is_offset, bool is_shift, std::int64_t extra) {
  if (is_offset && is_shift) return fail(Errc::InvalidArgument, "a reference can't be both shifted and offset");
  if (op < -1) return fail(Errc::InvalidArgument, "that's not an operand");
  // OverlayAddressSpace.translateAddress: past the overlay's blocks is the space beneath.
  if (to.space->overlay_base != nullptr && program_->block_at(to) == nullptr) to.space = to.space->overlay_base;
  auto from_key = reference_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  auto to_key = reference_key(to);
  if (!to_key) return std::unexpected(to_key.error());
  bool primary = false;
  // BigRefListV0 from the external entry address, where a loader puts every exported function: a
  // long list is looked up through its address index and appended to, not read whole each time.
  const auto append_entry_point = [&]() -> Result<bool> {
    if (from.valid() || writer_->find_table(kFromRefs) == nullptr) return false;
    auto head = writer_->get(kFromRefs, long_value(*from_key));
    if (!head) return std::unexpected(head.error());
    if (!head->has_value() || !(**head).values.at(kRefData).null) return false;
    const std::string name = big_table(true, *from_key);
    auto same_to = writer_->keys_where(name, 0, long_value(*to_key));
    if (!same_to) return std::unexpected(same_to.error());
    for (const db::Value& key : *same_to) {
      auto row = writer_->get(name, key);
      if (!row) return std::unexpected(row.error());
      if (row->has_value() && static_cast<int>((**row).values.at(3).integer) == op) return false;  // a change to it: the long way
    }
    auto next = writer_->next_key(name);
    if (!next) return std::unexpected(next.error());
    Record row;
    row.key = long_value(std::max<std::int64_t>(*next, 0));
    row.values = {long_value(*to_key), byte_value(source_flags(source, default_source_, analysis_source_) | (is_offset ? kOffset : 0) | (is_shift ? kShift : 0)),
                  byte_value(type), byte_value(op), long_value(-1), long_value(extra)};
    if (auto w = writer_->put(name, row); !w) return std::unexpected(w.error());
    Record record = std::move(**head);
    record.values[kRefCount] = int_value(static_cast<std::int32_t>(record.values.at(kRefCount).integer + 1));
    if (auto w = writer_->put(kFromRefs, record); !w) return std::unexpected(w.error());
    return true;
  };
  auto quick = append_entry_point();
  if (!quick) return std::unexpected(quick.error());
  auto from_refs = *quick ? Result<std::unique_ptr<RefList>>(std::make_unique<RefList>()) : read_refs(true, *from_key);
  if (!from_refs) return std::unexpected(from_refs.error());
  if (const auto old = std::ranges::find_if((*from_refs)->entries, [&](const Entry& e) { return e.address == *to_key && e.op == op; });
      old != (*from_refs)->entries.end()) {
    const bool same_kind = ((old->flags & kShift) != 0) == is_shift && ((old->flags & kOffset) != 0) == is_offset &&
                           (!(is_shift || is_offset) || old->offset == extra);
    if (same_kind) {
      type = combine_ref_types(type, old->type);
      if (type == old->type) return {};
    }
    primary = (old->flags & kPrimaryRef) != 0;
    const bool was_fall_through = old->type == ref_fall_through_;
    if (auto r = remove_ref(*from_key, *to_key, op); !r) return r;
    if (was_fall_through && type != ref_fall_through_) {
      if (auto r = fall_through_changed(from, std::nullopt, op); !r) return r;
    }
    from_refs = read_refs(true, *from_key);
    if (!from_refs) return std::unexpected(from_refs.error());
  }
  const bool local = to.space->is_stack() || to.space->type == program::SpaceType::Register;
  RefList& fr = **from_refs;
  // An appended entry point's list was there already, and its from-address isn't one: not primary.
  primary = primary || (!*quick && (!fr.exists || (from.valid() && std::ranges::none_of(fr.entries, [&](const Entry& e) { return e.op == op; }))));
  const auto entry = [&](std::int64_t other) {
    Entry e;
    e.address = other;
    e.type = type;
    e.op = op;
    e.offset = extra;
    e.flags = source_flags(source, default_source_, analysis_source_) | (primary ? kPrimaryRef : 0) | (is_offset ? kOffset : 0) | (is_shift ? kShift : 0);
    return e;
  };
  if (!*quick) {
    if (auto r = make_room_for_ref(fr); !r) return r;
    fr.entries.push_back(entry(*to_key));
    if (auto r = save_refs(fr, {}); !r) return r;
  }
  if (local) return {};
  // BigRefListV0.addRef: a long list takes a row, and what's in it already needn't be read. Without
  // this, an address that everything calls costs more with each call to it.
  const auto append_big = [&](const Entry& added) -> Result<bool> {
    if (writer_->find_table(kToRefs) == nullptr) return false;
    auto head = writer_->get(kToRefs, long_value(*to_key));
    if (!head) return std::unexpected(head.error());
    if (!head->has_value() || !(**head).values.at(kRefData).null) return false;
    Record record = std::move(**head);
    const std::string name = big_table(false, *to_key);
    auto next = writer_->next_key(name);
    if (!next) return std::unexpected(next.error());
    Record row;
    row.key = long_value(std::max<std::int64_t>(*next, 0));
    row.values = {long_value(added.address), byte_value(added.flags), byte_value(added.type), byte_value(added.op), long_value(added.symbol), long_value(added.offset)};
    if (auto w = writer_->put(name, row); !w) return std::unexpected(w.error());
    record.values[kRefCount] = int_value(static_cast<std::int32_t>(record.values.at(kRefCount).integer + 1));
    record.values[kRefLevel] = byte_value(std::max(static_cast<int>(record.values.at(kRefLevel).integer), ref_level(added.type)));
    if (auto w = writer_->put(kToRefs, record); !w) return std::unexpected(w.error());
    return true;
  };
  auto appended = append_big(entry(*from_key));
  if (!appended) return std::unexpected(appended.error());
  if (!*appended) {
    auto to_refs = read_refs(false, *to_key);
    if (!to_refs) return std::unexpected(to_refs.error());
    RefList& tr = **to_refs;
    if (auto r = make_room_for_ref(tr); !r) return r;
    tr.entries.push_back(entry(*from_key));
    if (auto r = save_refs(tr, {}); !r) return r;
  }
  if (type == ref_fall_through_) return fall_through_changed(from, to, op);
  return {};
}

int Editor::combine_ref_types(int fresh, int old) const {
  if (fresh == old) return old;
  if (fresh < 100) return fresh;  // any new flow reference replaces the old type
  if (old < 100) return old;      // and flow is kept over a new data reference
  const auto indirect = [&](int t) { return t == ref_data_ind_ || t == ref_read_ind_ || t == ref_write_ind_ || t == ref_read_write_ind_; };
  if (fresh == ref_data_) return old;
  if (fresh == ref_data_ind_ && indirect(old)) return old;
  if (fresh == ref_read_ && (old == ref_write_ || old == ref_read_write_)) return ref_read_write_;
  if (fresh == ref_write_ && (old == ref_read_ || old == ref_read_write_)) return ref_read_write_;
  if (fresh == ref_read_ind_ && (old == ref_write_ind_ || old == ref_read_write_ind_)) return ref_read_write_ind_;
  if (fresh == ref_write_ind_ && (old == ref_read_ind_ || old == ref_read_write_ind_)) return ref_read_write_ind_;
  return fresh;
}

Result<void> Editor::remove_ref(std::int64_t from_key, std::int64_t to_key, int op, bool tell_instruction) {
  bool fall_through = false;
  for (const bool from : {true, false}) {
    auto list = read_refs(from, from ? from_key : to_key);
    if (!list) return std::unexpected(list.error());
    const std::int64_t other = from ? to_key : from_key;
    auto& entries = (*list)->entries;
    const auto it = std::ranges::find_if(entries, [&](const Entry& e) { return e.address == other && e.op == op; });
    if (it == entries.end()) continue;
    fall_through = fall_through || it->type == ref_fall_through_;
    const std::vector<std::int64_t> gone = (*list)->big ? std::vector<std::int64_t>{it->row} : std::vector<std::int64_t>{};
    entries.erase(it);
    if (auto r = save_refs(**list, gone); !r) return r;
  }
  if (fall_through && tell_instruction) return fall_through_changed(program_->decode(from_key), std::nullopt, op);
  return {};
}

Result<void> Editor::remove_refs_from_op(std::int64_t from_key, int op, bool only_non_memory) {
  auto list = read_refs(true, from_key);
  if (!list) return std::unexpected(list.error());
  for (const Entry& e : (*list)->entries) {
    if (e.op != op) continue;
    if (only_non_memory) {
      const Address to = program_->decode(e.address);
      if (to.valid() && to.space->is_memory()) continue;
    }
    if (auto r = remove_ref(from_key, e.address, op); !r) return r;
  }
  return {};
}

Result<std::optional<Editor::KeptReference>> Editor::external_reference_from(Address from) {
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  auto list = read_refs(true, *key);
  if (!list) return std::unexpected(list.error());
  for (const Entry& e : (*list)->entries) {
    if (e.op != 0) continue;
    const Address to = program_->decode(e.address);
    if (!to.valid() || to.space->type != program::SpaceType::External) continue;
    // RefListFlagsV0's source, DEFAULT and ANALYSIS swapped back.
    const int id = (e.flags & 1) | ((e.flags >> 5) << 1);
    const int source = id == 0 ? default_source_ : id == 2 ? analysis_source_ : id;
    return std::optional<KeptReference>{KeptReference{to, e.type, source}};
  }
  return std::optional<KeptReference>{};
}

Result<void> Editor::restore_external_reference(Address from, const KeptReference& ref) {
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  if (auto r = remove_refs_from_op(*key, 0, false); !r) return r;
  return add_ref(from, ref.to, ref.type, ref.source, 0, false, false, 0);
}

Result<void> Editor::restore_reference(const program::Reference& ref) {
  if (!ref.to.valid()) return fail(Errc::InvalidArgument, "a reference to nowhere");
  if (ref.to.space->type == program::SpaceType::External) {
    // addExternalReference onto the location there: the operand's other references go.
    auto key = address_key(ref.from);
    if (!key) return std::unexpected(key.error());
    if (auto r = remove_refs_from_op(*key, ref.op, false); !r) return r;
    return add_ref(ref.from, ref.to, ref.type, ref.source, ref.op, false, false, 0);
  }
  if (ref.to.space->type == program::SpaceType::Stack) return add_stack_reference(ref.from, ref.op, static_cast<int>(static_cast<std::int64_t>(ref.to.offset)), ref.type, ref.source);
  Result<void> r;
  if (ref.to.space->type == program::SpaceType::Register) {
    r = add_register_reference(ref.from, ref.op, ref.to, ref.type, ref.source);
  } else if (ref.offset) {
    // OffsetReferenceDB.getBaseAddress: into an EXTERNAL block, the reference itself.
    const program::MemoryBlock* block = program_->block_at(ref.to);
    const bool external_block = block != nullptr && block->name == "EXTERNAL";
    const Address base = external_block ? ref.to : Address{ref.to.space, (ref.to.offset - static_cast<std::uint64_t>(ref.offset_or_shift)) & ref.to.space->max_offset()};
    r = add_offset_reference(ref.from, base, true, ref.offset_or_shift, ref.type, ref.source, ref.op);
  } else if (ref.shifted) {
    r = add_shifted_reference(ref.from, ref.to, static_cast<int>(ref.offset_or_shift), ref.type, ref.source, ref.op);
  } else {
    r = add_memory_reference(ref.from, ref.to, ref.type, ref.source, ref.op);
  }
  if (!r) return r;
  return set_reference_primary(ref.from, ref.to, ref.op, ref.primary);
}

Result<void> Editor::add_memory_reference(Address from, Address to, int type, int source, int op) {
  if (!from.space->is_memory()) return fail(Errc::InvalidArgument, "a reference has to come from memory");
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  if (auto r = remove_refs_from_op(*key, op, to.space->is_memory()); !r) return r;
  return add_ref(from, to, type, source, op, false, false, 0);
}

Result<void> Editor::add_stack_reference(Address from, int op, int offset, int type, int source) {
  if (!from.space->is_memory()) return fail(Errc::InvalidArgument, "a reference has to come from memory");
  if (type < 100) return fail(Errc::InvalidArgument, "a stack reference has to be a data reference");
  auto inside = function_holding(from);
  if (!inside) return std::unexpected(inside.error());
  if (!inside->has_value()) return fail(Errc::InvalidArgument, "a stack reference has to be from inside a function");
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  if (auto r = remove_refs_from_op(*key, op, false); !r) return r;
  const Address to{program_->addresses().stack_space(), static_cast<std::uint64_t>(static_cast<std::int64_t>(offset))};
  return add_ref(from, to, type, source, op, false, false, 0);
}

Result<void> Editor::add_register_reference(Address from, int op, Address reg, int type, int source) {
  if (!from.space->is_memory()) return fail(Errc::InvalidArgument, "a reference has to come from memory");
  if (type < 100) return fail(Errc::InvalidArgument, "a register reference has to be a data reference");
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  if (auto r = remove_refs_from_op(*key, op, false); !r) return r;
  return add_ref(from, reg, type, source, op, false, false, 0);
}

Result<void> Editor::add_offset_reference(Address from, Address to, bool to_is_base, std::int64_t offset, int type, int source, int op) {
  if (!from.space->is_memory() || !to.space->is_memory()) return fail(Errc::InvalidArgument, "an offset reference is between memory addresses");
  // Into the EXTERNAL block the reference is to the base, as the block may move.
  const auto external = [&](Address a) {
    const program::MemoryBlock* b = program_->block_at(a);
    return b != nullptr && b->name == "EXTERNAL";
  };
  const std::uint64_t mask = to.space->max_offset();
  if (external(to)) {
    if (!to_is_base) {
      const Address base{to.space, (to.offset - static_cast<std::uint64_t>(offset)) & mask};
      if (external(base)) to = base;
    }
  } else if (to_is_base) {
    to.offset = (to.offset + static_cast<std::uint64_t>(offset)) & mask;
  }
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  if (auto r = remove_refs_from_op(*key, op, true); !r) return r;
  return add_ref(from, to, type, source, op, true, false, offset);
}

Result<void> Editor::add_shifted_reference(Address from, Address to, int shift, int type, int source, int op) {
  if (!from.space->is_memory() || !to.space->is_memory()) return fail(Errc::InvalidArgument, "a shifted reference is between memory addresses");
  auto key = address_key(from);
  if (!key) return std::unexpected(key.error());
  if (auto r = remove_refs_from_op(*key, op, true); !r) return r;
  return add_ref(from, to, type, source, op, false, true, shift);
}

Result<void> Editor::remove_reference(Address from, Address to, int op) {
  auto from_key = reference_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  auto to_key = reference_key(to);
  if (!to_key) return std::unexpected(to_key.error());
  return remove_ref(*from_key, *to_key, op);
}

// removeAllFrom: the instruction is told, but what it would put back goes with the rest.
Result<void> Editor::remove_references_from(Address from) {
  auto key = program_->address_map().key_of(from);
  if (!key) return {};
  auto list = read_refs(true, *key);
  if (!list) return std::unexpected(list.error());
  for (const Entry& e : (*list)->entries) {
    if (auto r = remove_ref(*key, e.address, e.op, false); !r) return r;
  }
  return {};
}

Result<bool> Editor::has_reference(Address from, Address to, int op) {
  auto from_key = reference_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  auto to_key = reference_key(to);
  if (!to_key) return std::unexpected(to_key.error());
  auto list = read_refs(true, *from_key);
  if (!list) return std::unexpected(list.error());
  return std::ranges::any_of((*list)->entries, [&](const Entry& e) { return e.address == *to_key && e.op == op; });
}

// ReferenceDBManager.moveAddressRange: what's from the range goes with it, what it holds that's
// default is made again from the code, and what only points into it stays where it is.
Result<void> Editor::move_references(Address from, Address to, std::uint64_t length, const listing::ListingModel& model) {
  const std::uint64_t last = from.offset + length - 1;
  std::vector<Address> sources;
  const auto& refs = model.references().from();
  for (auto it = refs.lower_bound(from); it != refs.end() && it->first.space == from.space && it->first.offset <= last; ++it) sources.push_back(it->first);
  if (to > from) std::ranges::reverse(sources);  // nothing lands on what's still to move
  for (const Address& old_from : sources) {
    auto from_key = reference_key(old_from);
    if (!from_key) return std::unexpected(from_key.error());
    auto list = read_refs(true, *from_key);
    if (!list) return std::unexpected(list.error());
    const std::vector<Entry> entries = (*list)->entries;
    clearing_fall_throughs_ = true;  // the instruction keeps its flags
    for (const Entry& e : entries) {
      if (auto r = remove_ref(*from_key, e.address, e.op); !r) {
        clearing_fall_throughs_ = false;
        return r;
      }
    }
    const Address new_from{to.space, to.offset + (old_from.offset - from.offset)};
    for (const Entry& e : entries) {
      const int id = (e.flags & 1) | (((e.flags >> 5) & 1) << 1);
      const int source = id == 0 ? default_source_ : id == 2 ? analysis_source_ : id;
      if (source == default_source_) continue;
      Address target = program_->decode(e.address);
      if (target.space == from.space && target.offset >= from.offset && target.offset <= last) target = {to.space, to.offset + (target.offset - from.offset)};
      if (auto r = add_ref(new_from, target, e.type, source, e.op, (e.flags & kOffset) != 0, (e.flags & kShift) != 0, e.offset); !r) {
        clearing_fall_throughs_ = false;
        return r;
      }
      if ((e.flags & kHasSymbol) != 0) {
        if (auto r = set_reference_association(new_from, target, e.op, e.symbol); !r) {
          clearing_fall_throughs_ = false;
          return r;
        }
      }
    }
    clearing_fall_throughs_ = false;
  }
  return {};
}

// ClearCmd.removeRefs: those from `sources` alone.
Result<void> Editor::remove_references_from(Address from, const std::set<int>& sources) {
  auto key = program_->address_map().key_of(from);
  if (!key) return {};
  auto list = read_refs(true, *key);
  if (!list) return std::unexpected(list.error());
  for (const Entry& e : (*list)->entries) {
    const int id = (e.flags & 1) | (((e.flags >> 5) & 1) << 1);
    if (!sources.contains(id == 0 ? default_source_ : id == 2 ? analysis_source_ : id)) continue;
    if (auto r = remove_ref(*key, e.address, e.op); !r) return r;
  }
  return {};
}

Result<void> Editor::remove_references_to(Address to) {
  auto key = program_->address_map().key_of(to);
  if (!key) return {};
  auto list = read_refs(false, *key);
  if (!list) return std::unexpected(list.error());
  for (const Entry& e : (*list)->entries) {
    if (auto r = remove_ref(e.address, *key, e.op); !r) return r;
  }
  return {};
}

Result<void> Editor::set_reference_primary(Address from, Address to, int op, bool primary) {
  auto from_key = reference_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  auto to_key = reference_key(to);
  if (!to_key) return std::unexpected(to_key.error());
  auto list = read_refs(true, *from_key);
  if (!list) return std::unexpected(list.error());
  auto& entries = (*list)->entries;
  const auto it = std::ranges::find_if(entries, [&](const Entry& e) { return e.address == *to_key && e.op == op; });
  if (it == entries.end() || ((it->flags & kPrimaryRef) != 0) == primary) return {};
  std::optional<std::int64_t> previous;
  if (primary) {
    for (Entry& e : entries) {
      if (e.op == op && (e.flags & kPrimaryRef) != 0) {
        previous = e.address;
        e.flags &= ~kPrimaryRef;
      }
    }
  }
  it->flags = primary ? it->flags | kPrimaryRef : it->flags & ~kPrimaryRef;
  if (auto r = save_refs(**list, {}); !r) return r;
  const auto set_in_to = [&](std::int64_t target, bool on) -> Result<void> {
    auto to_list = read_refs(false, target);
    if (!to_list) return std::unexpected(to_list.error());
    for (Entry& e : (*to_list)->entries) {
      if (e.address == *from_key && e.op == op) e.flags = on ? e.flags | kPrimaryRef : e.flags & ~kPrimaryRef;
    }
    return (*to_list)->exists ? save_refs(**to_list, {}) : Result<void>{};
  };
  if (auto r = set_in_to(*to_key, primary); !r) return r;
  if (previous) return set_in_to(*previous, false);
  return {};
}

Result<void> Editor::set_ref_symbol(std::int64_t from_key, std::int64_t to_key, int op, std::int64_t symbol) {
  for (const bool from : {true, false}) {
    auto list = read_refs(from, from ? from_key : to_key);
    if (!list) return std::unexpected(list.error());
    const std::int64_t other = from ? to_key : from_key;
    bool changed = false;
    for (Entry& e : (*list)->entries) {
      if (e.address != other || e.op != op) continue;
      e.symbol = symbol;
      e.flags = symbol >= 0 ? e.flags | kHasSymbol : e.flags & ~kHasSymbol;
      changed = true;
    }
    if (changed) {
      if (auto r = save_refs(**list, {}); !r) return r;
    }
  }
  return {};
}

Result<void> Editor::set_reference_association(Address from, Address to, int op, std::int64_t symbol) {
  auto from_key = reference_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  auto to_key = reference_key(to);
  if (!to_key) return std::unexpected(to_key.error());
  return set_ref_symbol(*from_key, *to_key, op, symbol);
}

// Set Operand Label: AssociateSymbolCmd's ReferenceManager.setAssociation, or
// removeAssociation with no name. Only a stored label (not a function, not external) is tied to
// a reference; anything else is left as it is.
Result<void> Editor::set_operand_label(Address from, Address to, int op, const std::optional<std::string>& name, std::int64_t parent) {
  auto exists = has_reference(from, to, op);
  if (!exists) return std::unexpected(exists.error());
  if (!*exists) {
    return fail(Errc::NotFound, "no reference from " + program::ghidra_address_string(from) + " to " + program::ghidra_address_string(to) + " in operand " + std::to_string(op));
  }
  if (!name) return set_reference_association(from, to, op, -1);
  // SymbolTable.getSymbol(name, address, namespace): no namespace is the global one.
  auto found = find_symbol(to, *name, parent);
  if (!found) return std::unexpected(found.error());
  if (!*found) return fail(Errc::NotFound, "No symbol found for " + *name);
  auto record = symbol(**found);
  if (!record) return std::unexpected(record.error());
  if (static_cast<int>(record->values[kType].integer) != label_type_ || (to.space != nullptr && to.space->type == program::SpaceType::External)) return {};
  return set_reference_association(from, to, op, **found);
}

// FunctionManagerDB.removeVariableRefs, for one address.
Result<void> Editor::release_variable_references(std::int64_t function, std::int64_t from_key) {
  auto list = read_refs(true, from_key);
  if (!list) return std::unexpected(list.error());
  for (const Entry& e : (*list)->entries) {
    const Address to = program_->decode(e.address);
    if (to.valid() && (to.space->is_stack() || to.space->type == program::SpaceType::Register)) {
      if (auto r = remove_ref(from_key, e.address, e.op); !r) return r;
      continue;
    }
    if (e.symbol < 0) continue;
    auto holder = writer_->get(kSymbols, long_value(e.symbol));
    if (!holder) return std::unexpected(holder.error());
    if (!holder->has_value() || (**holder).values[kParent].integer != function) continue;
    const int type = static_cast<int>((**holder).values[kType].integer);
    if (type != parameter_type_ && type != local_type_) continue;
    if (auto r = to.valid() && to.space->is_memory() ? set_ref_symbol(from_key, e.address, e.op, -1) : remove_ref(from_key, e.address, e.op); !r) return r;
  }
  return {};
}

// InstructionDB.clearFallThroughRefs.
Result<void> Editor::clear_fall_through_refs(Address at, std::optional<Address> keep) {
  if (clearing_fall_throughs_) return {};
  auto from = reference_key(at);
  if (!from) return std::unexpected(from.error());
  auto list = read_refs(true, *from);
  if (!list) return std::unexpected(list.error());
  std::optional<std::int64_t> kept;
  if (keep) {
    auto to = reference_key(*keep);
    if (!to) return std::unexpected(to.error());
    kept = *to;
  }
  clearing_fall_throughs_ = true;
  bool preserved = false;
  const std::vector<Entry> entries = (*list)->entries;
  for (const Entry& e : entries) {
    if (e.type != ref_fall_through_) continue;
    if (!preserved && kept == e.address) {
      preserved = true;
      continue;
    }
    if (auto r = remove_ref(*from, e.address, e.op); !r) {
      clearing_fall_throughs_ = false;
      return r;
    }
  }
  clearing_fall_throughs_ = false;
  return {};
}

// ReferenceDBManager.symbolRemoved: what was tied to a label lets go of it.
Result<void> Editor::release_references(const Record& label) {
  const std::int64_t to_key = label.values[kAddress].integer;
  auto list = read_refs(false, to_key);
  if (!list) return std::unexpected(list.error());
  for (const Entry& e : (*list)->entries) {
    if (e.symbol != label.key.integer) continue;
    if (auto r = set_ref_symbol(e.address, to_key, e.op, -1); !r) return r;
  }
  return {};
}

Result<void> Editor::set_reference_type(Address from, Address to, int op, int type) {
  auto from_key = reference_key(from);
  if (!from_key) return std::unexpected(from_key.error());
  auto to_key = reference_key(to);
  if (!to_key) return std::unexpected(to_key.error());
  bool was_fall_through = false;
  for (const bool in_from : {true, false}) {
    auto list = read_refs(in_from, in_from ? *from_key : *to_key);
    if (!list) return std::unexpected(list.error());
    const std::int64_t other = in_from ? *to_key : *from_key;
    bool changed = false;
    for (Entry& e : (*list)->entries) {
      if (e.address != other || e.op != op) continue;
      was_fall_through = was_fall_through || e.type == ref_fall_through_;
      e.type = type;
      changed = true;
    }
    if (changed) {
      if (auto r = save_refs(**list, {}); !r) return r;
    }
  }
  if (was_fall_through) return fall_through_changed(from, std::nullopt, op);
  return {};
}

Result<void> Editor::add_entry_point(Address to) {
  if (!to.space->is_memory()) return fail(Errc::InvalidArgument, "an entry point has to be in memory");
  return add_ref({}, to, ref_external_, default_source_, -1, false, false, 0);
}

Result<void> Editor::remove_entry_point(Address to) {
  auto key = program_->address_map().key_of(to);
  if (!key) return {};
  return remove_ref(kExtFromAddress, *key, -1);
}

}  // namespace geryon::edit
