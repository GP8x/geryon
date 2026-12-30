#include "range_map.hh"

#include <algorithm>

#include "records.hh"

namespace geryon::edit::detail {

using db::Record;
using program::Address;

namespace {

constexpr std::size_t kTo = 0, kValue = 1;

bool same(const db::Value& a, const std::optional<db::Value>& b) {
  return b && a.kind == b->kind && a.integer == b->integer && a.bytes == b->bytes;
}

Address next_of(Address a) { return {a.space, (a.offset + 1) & a.space->max_offset()}; }
Address previous_of(Address a) { return {a.space, (a.offset - 1) & a.space->max_offset()}; }

}  // namespace

RangeMap::RangeMap(db::Writer& writer, const program::Program& program, std::string name, db::FieldKind kind, bool indexed, KeyOf key_of)
    : writer_(writer), program_(program), table_("Range Map - " + name), kind_(kind), indexed_(indexed), key_of_(std::move(key_of)) {}

Address RangeMap::start_of(const Record& record) const { return program_.decode(record.key.integer); }
Address RangeMap::end_of(const Record& record) const { return program_.decode(record.values[kTo].integer); }
bool RangeMap::exists() const { return writer_.find_table(table_) != nullptr; }

Result<void> RangeMap::create() {
  db::Schema s;
  s.version = 0;
  s.key_name = "From";
  const auto column = [&](const char* name, db::FieldKind kind) {
    db::Column c;
    c.name = name;
    c.type.kind = kind;
    c.type.code = static_cast<std::uint8_t>(kind);
    s.columns.push_back(std::move(c));
  };
  column("To", db::FieldKind::Long);
  column("Value", kind_);
  std::vector<int> indexes;
  if (indexed_) indexes.push_back(static_cast<int>(kValue));
  return writer_.create_table(table_, std::move(s), indexes);
}

Result<void> RangeMap::add(Address first, Address last, const db::Value& value) {
  auto from = key_of_(first);
  if (!from) return std::unexpected(from.error());
  auto to = key_of_(last);
  if (!to) return std::unexpected(to.error());
  Record r;
  r.key = long_value(*from);
  r.values = {long_value(*to), value};
  return writer_.put(table_, r);
}

Result<std::optional<Record>> RangeMap::after(Address address, bool inclusive) {
  const auto key = program_.address_map().key_of(address);
  for (const program::AddressMap::KeyRange& range : program_.address_map().key_ranges(address.space)) {
    if (range.first + static_cast<std::uint64_t>(range.last_key - range.first_key) < address.offset) continue;
    const bool inside = key && range.first_key <= *key && *key <= range.last_key;
    const std::int64_t from = inside ? *key : range.first_key;
    if (!inside || inclusive) {
      auto here = writer_.get(table_, long_value(from));
      if (!here) return here;
      if (here->has_value()) return here;
    }
    auto next = writer_.after(table_, long_value(from));
    if (!next) return next;
    if (next->has_value() && (**next).key.integer <= range.last_key) return next;
  }
  return std::optional<Record>{};
}

Result<std::optional<Record>> RangeMap::before(Address address, bool inclusive) {
  const auto key = program_.address_map().key_of(address);
  const auto ranges = program_.address_map().key_ranges(address.space);
  for (auto range = ranges.rbegin(); range != ranges.rend(); ++range) {
    if (range->first > address.offset) continue;
    const bool inside = key && range->first_key <= *key && *key <= range->last_key;
    const std::int64_t from = inside ? *key : range->last_key;
    if (!inside || inclusive) {
      auto here = writer_.get(table_, long_value(from));
      if (!here) return here;
      if (here->has_value()) return here;
    }
    auto next = writer_.before(table_, long_value(from));
    if (!next) return next;
    if (next->has_value() && (**next).key.integer >= range->first_key) return next;
  }
  return std::optional<Record>{};
}

// A range that wraps past the top of memory (an image base moved it) becomes two.
Result<void> RangeMap::split_wrapped() {
  if (checked_wrap_) return {};
  checked_wrap_ = true;
  const program::AddressSpace* space = program_.addresses().default_space();
  auto last = before({space, space->max_offset()}, true);
  if (!last) return std::unexpected(last.error());
  if (!last->has_value()) return {};
  const Record& r = **last;
  const Address start = start_of(r), end = end_of(r);
  if (start.space != end.space || start.offset <= end.offset) return {};
  const db::Value value = r.values[kValue];
  if (auto gone = writer_.erase(table_, r.key); !gone) return std::unexpected(gone.error());
  if (auto done = add(start, {space, space->max_offset()}, value); !done) return done;
  return add({space, 0}, end, value);
}

Result<std::optional<Address>> RangeMap::check_before(Address first, Address last, const std::optional<db::Value>& value) {
  auto previous = before(first, false);
  if (!previous) return std::unexpected(previous.error());
  if (!previous->has_value()) return std::optional<Address>{first};
  const Record& r = **previous;
  const Address start = start_of(r), end = end_of(r);
  if (end.space != first.space) return std::optional<Address>{first};
  if (same(r.values[kValue], value)) {
    if (end.offset >= last.offset) return std::optional<Address>{};
    if (end.offset + 1 == first.offset || first.offset <= end.offset) {
      if (auto gone = writer_.erase(table_, r.key); !gone) return std::unexpected(gone.error());
      return std::optional<Address>{start};
    }
    return std::optional<Address>{first};
  }
  if (end.offset < first.offset) return std::optional<Address>{first};
  const db::Value kept = r.values[kValue];
  Record shorter = r;
  auto to = key_of_(previous_of(first));
  if (!to) return std::unexpected(to.error());
  shorter.values[kTo] = long_value(*to);
  if (auto put = writer_.put(table_, shorter); !put) return std::unexpected(put.error());
  if (end.offset > last.offset) {
    if (auto done = add(next_of(last), end, kept); !done) return std::unexpected(done.error());
  }
  return std::optional<Address>{first};
}

Result<Address> RangeMap::fix_inside(Address first, Address last, const std::optional<db::Value>& value) {
  Address end = last;
  auto at = after(first, true);
  if (!at) return std::unexpected(at.error());
  while (at->has_value() && start_of(**at).offset <= last.offset) {
    const Record r = **at;
    if (auto gone = writer_.erase(table_, r.key); !gone) return std::unexpected(gone.error());
    const Address record_end = end_of(r);
    if (record_end.offset > last.offset) {
      if (same(r.values[kValue], value)) {
        end = record_end;
      } else if (auto done = add(next_of(last), record_end, r.values[kValue]); !done) {
        return std::unexpected(done.error());
      }
      break;
    }
    if (start_of(r).offset == last.offset) break;
    at = after(next_of(start_of(r)), true);
    if (!at) return std::unexpected(at.error());
  }
  return end;
}

Result<Address> RangeMap::merge_next(Address last, const std::optional<db::Value>& value) {
  if (last.offset == last.space->max_offset()) return last;
  const Address next = next_of(last);
  auto key = program_.address_map().key_of(next);
  if (!key) return last;
  auto record = writer_.get(table_, long_value(*key));
  if (!record) return std::unexpected(record.error());
  if (record->has_value() && same((**record).values[kValue], value)) {
    if (auto gone = writer_.erase(table_, (**record).key); !gone) return std::unexpected(gone.error());
    return end_of(**record);
  }
  return last;
}

Result<void> RangeMap::paint_ready() {
  if (!exists()) {
    if (auto r = create(); !r) return r;
  }
  return split_wrapped();
}

Result<void> RangeMap::paint(Address first, Address last, const std::optional<db::Value>& value) {
  if (!value && !exists()) return {};
  if (auto r = paint_ready(); !r) return r;
  auto start = check_before(first, last, value);
  if (!start) return std::unexpected(start.error());
  if (!start->has_value()) return {};
  auto end = fix_inside(**start, last, value);
  if (!end) return std::unexpected(end.error());
  auto merged = merge_next(*end, value);
  if (!merged) return std::unexpected(merged.error());
  if (value) {
    if (auto r = add(**start, *merged, *value); !r) return r;
  }
  bool empty = true;
  auto scanned = writer_.scan(table_, [&](const Record&) {
    empty = false;
    return false;
  });
  if (!scanned) return scanned;
  if (empty) return writer_.delete_table(table_);
  return {};
}

Result<void> RangeMap::change(Address first, Address last, const Change& change) {
  if (auto r = paint_ready(); !r) return r;
  struct Piece {
    Address first, last;
    std::optional<db::Value> value;
  };
  std::vector<Piece> pieces;
  for (Address at = first;;) {
    auto holding = before(at, true);
    if (!holding) return std::unexpected(holding.error());
    Address stop = last;
    std::optional<db::Value> was;
    if (holding->has_value() && end_of(**holding).space == at.space && end_of(**holding).offset >= at.offset) {
      was = (**holding).values[kValue];
      stop.offset = std::min(stop.offset, end_of(**holding).offset);
    } else {
      auto next = after(at, false);
      if (!next) return std::unexpected(next.error());
      if (next->has_value() && start_of(**next).offset <= last.offset) stop.offset = start_of(**next).offset - 1;
    }
    pieces.push_back({at, stop, change(was)});
    if (stop.offset == last.offset) break;
    at = next_of(stop);
  }
  for (const Piece& piece : pieces) {
    if (auto r = paint(piece.first, piece.last, piece.value); !r) return r;
  }
  return {};
}

Result<std::optional<db::Value>> RangeMap::value_at(Address address) {
  if (!exists()) return std::optional<db::Value>{};
  auto record = before(address, true);
  if (!record) return std::unexpected(record.error());
  if (!record->has_value()) return std::optional<db::Value>{};
  const Address start = start_of(**record), end = end_of(**record);
  if (start.space != address.space || start.offset > address.offset || end.offset < address.offset) return std::optional<db::Value>{};
  return std::optional<db::Value>{(**record).values[kValue]};
}

Result<void> RangeMap::move(Address from, Address to, std::uint64_t length) {
  if (!exists()) return {};
  const Address last{from.space, from.offset + length - 1};
  struct Piece {
    std::uint64_t first, last;
    db::Value value;
  };
  std::vector<Piece> pieces;
  auto scanned = writer_.scan(table_, [&](const Record& r) {
    const Address start = start_of(r), end = end_of(r);
    if (start.space == from.space && start.offset <= last.offset && from.offset <= end.offset) {
      pieces.push_back({std::max(start.offset, from.offset), std::min(end.offset, last.offset), r.values[kValue]});
    }
    return true;
  });
  if (!scanned) return scanned;
  if (auto r = paint(from, last, std::nullopt); !r) return r;
  for (const Piece& p : pieces) {
    if (auto r = paint({to.space, to.offset + (p.first - from.offset)}, {to.space, to.offset + (p.last - from.offset)}, p.value); !r) return r;
  }
  return {};
}

Result<std::vector<db::Value>> RangeMap::values_in(Address first, Address last) {
  std::vector<db::Value> out;
  if (!exists()) return out;
  const auto keep = [&](const Record& r) {
    if (start_of(r).space != first.space || first.offset > end_of(r).offset) return;
    const db::Value& value = r.values[kValue];
    if (std::ranges::none_of(out, [&](const db::Value& v) { return same(v, value); })) out.push_back(value);
  };
  // Ranges don't overlap: what starts before `first` is the only one that may reach it from there.
  auto at = before(first, true);
  if (!at) return std::unexpected(at.error());
  if (at->has_value()) keep(**at);
  at = after(first, false);
  while (true) {
    if (!at) return std::unexpected(at.error());
    if (!at->has_value() || start_of(**at).offset > last.offset) return out;
    keep(**at);
    at = after(start_of(**at), false);
  }
}

Result<std::optional<std::pair<Address, Address>>> RangeMap::first_range_in(Address first, Address last) {
  using Found = std::optional<std::pair<Address, Address>>;
  if (!exists()) return Found{};
  const auto cut = [&](const Record& r) -> Found {
    const Address start = start_of(r), end = end_of(r);
    if (start.space != first.space || end.offset < first.offset || start.offset > last.offset) return std::nullopt;
    return std::pair{Address{first.space, std::max(start.offset, first.offset)}, Address{first.space, std::min(end.offset, last.offset)}};
  };
  // Ranges don't overlap: what starts before `first` is the only one that may reach it from there.
  auto at = before(first, true);
  if (!at) return std::unexpected(at.error());
  if (at->has_value()) {
    if (Found found = cut(**at)) return found;
  }
  auto next = after(first, false);
  if (!next) return std::unexpected(next.error());
  return next->has_value() ? cut(**next) : Found{};
}

Result<bool> RangeMap::holds(const db::Value& value) {
  bool found = false;
  if (!exists()) return found;
  auto scanned = writer_.scan(table_, [&](const Record& r) {
    found = same(r.values[kValue], value);
    return !found;
  });
  if (!scanned) return std::unexpected(scanned.error());
  return found;
}

Result<std::optional<std::pair<Address, Address>>> RangeMap::extent(const db::Value& value) {
  std::optional<std::pair<Address, Address>> out;
  if (!exists()) return out;
  auto scanned = writer_.scan(table_, [&](const Record& r) {
    if (!same(r.values[kValue], value)) return true;
    const Address first = start_of(r), last = end_of(r);
    if (!out) {
      out.emplace(first, last);
    } else {
      if (first.offset < out->first.offset) out->first = first;
      if (last.offset > out->second.offset) out->second = last;
    }
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  return out;
}

}  // namespace geryon::edit::detail
