#include "geryon/program/references.hh"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <optional>
#include <set>

#include "geryon/db/writer.hh"
#include "geryon/program/program.hh"

namespace geryon::program {

namespace {

constexpr std::int64_t kExtFromAddress = -2;  // AddressMapDB.EXT_FROM_ADDRESS_LONG

// RefListFlagsV0
constexpr int kSourceLoBit = 0x01;
constexpr int kPrimary = 0x02;
constexpr int kOffset = 0x04;
constexpr int kHasSymbolId = 0x08;
constexpr int kShift = 0x10;
constexpr int kSourceHiBits = 0x60;

/// RefListFlagsV0.getSource: the flags hold their own source number, in which 0 and 2 are
/// swapped relative to SourceType storage ids (0 is DEFAULT, 2 is ANALYSIS).
int source_of(int flags, int default_storage, int analysis_storage) {
  const int id = (flags & kSourceLoBit) | ((flags & kSourceHiBits) >> 4);
  if (id == 0) return default_storage;
  if (id == 2) return analysis_storage;
  return id;
}

std::int64_t be64(const std::string& d, std::size_t at) {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v = (v << 8) | static_cast<unsigned char>(d[at + static_cast<std::size_t>(i)]);
  return static_cast<std::int64_t>(v);
}

Result<std::vector<Reference>> read_from_list(const Program& program, const db::Record& rec) {
  const db::Database& d = program.db();
  const int default_storage = compat::Profile::lookup(program.profile().source_types, "DEFAULT").value_or(2);
  const int analysis_storage = compat::Profile::lookup(program.profile().source_types, "ANALYSIS").value_or(0);
  std::vector<Reference> out;
  const std::int64_t key = rec.key.integer;
  const Address from_addr = key == kExtFromAddress ? Address{} : program.decode(key);
  const db::Value& data = rec.values.at(1);
  if (data.null) {
    // A long list moved into its own table, named after the key in hex.
    char name[48];
    std::snprintf(name, sizeof name, "FromBigRefList_%llx", static_cast<unsigned long long>(key));
    const db::TableInfo* big = d.find_table(name);
    if (big == nullptr) return fail(Errc::Parse, std::string("missing ") + name);
    auto rb = d.scan(*big, [&](const db::Record& br) {
      const auto& v = br.values;
      Reference x;
      x.from = from_addr;
      x.to = program.decode(v.at(0).integer);
      const int flags = static_cast<int>(v.at(1).integer) & 0xff;
      x.type = static_cast<int>(v.at(2).integer) & 0xff;
      x.op = static_cast<int>(v.at(3).integer);
      x.source = source_of(flags, default_storage, analysis_storage);
      x.primary = (flags & kPrimary) != 0;
      x.offset = (flags & kOffset) != 0;
      x.shifted = (flags & kShift) != 0;
      if ((flags & kHasSymbolId) != 0 && !v.at(4).null) x.symbol_id = v.at(4).integer;
      if ((x.offset || x.shifted) && !v.at(5).null) x.offset_or_shift = v.at(5).integer;
      out.push_back(std::move(x));
      return true;
    });
    if (!rb) return std::unexpected(rb.error());
    return out;
  }
  const std::string& b = data.bytes;
  const auto count = rec.values.at(0).integer;
  std::size_t pos = 0;
  for (std::int64_t i = 0; i < count; ++i) {
    if (pos + 11 > b.size()) return fail(Errc::Parse, "truncated reference list at " + from_addr.str());
    Reference x;
    x.from = from_addr;
    x.to = program.decode(be64(b, pos));
    const int flags = static_cast<unsigned char>(b[pos + 8]);
    x.type = static_cast<unsigned char>(b[pos + 9]);
    x.op = static_cast<signed char>(b[pos + 10]);
    pos += 11;
    x.source = source_of(flags, default_storage, analysis_storage);
    x.primary = (flags & kPrimary) != 0;
    x.offset = (flags & kOffset) != 0;
    x.shifted = (flags & kShift) != 0;
    if ((flags & kHasSymbolId) != 0) {
      if (pos + 8 > b.size()) return fail(Errc::Parse, "truncated reference list at " + from_addr.str());
      x.symbol_id = be64(b, pos);
      pos += 8;
    }
    if (x.offset || x.shifted) {
      if (pos + 8 > b.size()) return fail(Errc::Parse, "truncated reference list at " + from_addr.str());
      x.offset_or_shift = be64(b, pos);
      pos += 8;
    }
    out.push_back(std::move(x));
  }
  return out;
}

// ToAdapter: an address's sources, in the order the list holds them.
Result<std::vector<ReferenceTable::Source>> read_to_list(const Program& program, const db::Record& rec) {
  std::vector<ReferenceTable::Source> list;
  const auto source = [&](std::int64_t from_key, int type, int op) {
    list.push_back({from_key == kExtFromAddress ? Address{} : program.decode(from_key), op, type});
  };
  const db::Value& data = rec.values.at(1);
  if (data.null) {
    char name[48];
    std::snprintf(name, sizeof name, "BigRefList_%llx", static_cast<unsigned long long>(rec.key.integer));
    const db::TableInfo* big = program.db().find_table(name);
    if (big == nullptr) return fail(Errc::Parse, std::string("missing ") + name);
    auto rb = program.db().scan(*big, [&](const db::Record& br) {
      const auto& v = br.values;
      source(v.at(0).integer, static_cast<int>(v.at(2).integer) & 0xff, static_cast<int>(v.at(3).integer));
      return true;
    });
    if (!rb) return std::unexpected(rb.error());
    return list;
  }
  const std::string& b = data.bytes;
  const auto count = rec.values.at(0).integer;
  std::size_t pos = 0;
  for (std::int64_t i = 0; i < count && pos + 11 <= b.size(); ++i) {
    const std::int64_t from_key = be64(b, pos);
    const int flags = static_cast<unsigned char>(b[pos + 8]);
    source(from_key, static_cast<unsigned char>(b[pos + 9]), static_cast<signed char>(b[pos + 10]));
    pos += 11;
    if ((flags & kHasSymbolId) != 0) pos += 8;
    if ((flags & (kOffset | kShift)) != 0) pos += 8;
  }
  return list;
}

}  // namespace

Result<ReferenceTable> ReferenceTable::load(const Program& program) {
  ReferenceTable t;
  const db::Database& d = program.db();
  // The entry for `a`, which the tables' address order mostly puts at the end.
  const auto entry = [](auto& map, const Address& a) -> auto& {
    if (map.empty() || map.rbegin()->first < a) return map.emplace_hint(map.end(), a, typename std::remove_reference_t<decltype(map)>::mapped_type{})->second;
    return map[a];
  };
  // The two tables are read beside each other, each into its own part.
  // ToAdapter: the reference level of each referenced address (SymbolUtilities' *_LEVEL),
  // and its sources in the order the list holds them.
  auto to_read = std::async(std::launch::async, [&]() -> Result<void> {
    const db::TableInfo* to = d.find_table("TO REFS");
    if (to == nullptr) return {};
    std::optional<Error> to_problem;
    auto r = d.scan(*to, [&](const db::Record& rec) {
      const Address a = program.decode(rec.key.integer);
      if (!a.valid()) return true;
      entry(t.levels_, a) = rec.values.size() > 2 ? static_cast<int>(rec.values[2].integer) : 0;
      auto list = read_to_list(program, rec);
      if (!list) {
        to_problem = list.error();
        return false;
      }
      entry(t.to_, a) = std::move(*list);
      return true;
    });
    if (!r) return std::unexpected(r.error());
    if (to_problem) return std::unexpected(*to_problem);
    return {};
  });
  const auto from_read = [&]() -> Result<void> {
    const db::TableInfo* from = d.find_table("FROM REFS");
    if (from == nullptr) return {};
    std::optional<Error> problem;
    auto r = d.scan(*from, [&](const db::Record& rec) {
      auto refs = read_from_list(program, rec);
      if (!refs) {
        problem = refs.error();
        return false;
      }
      if (rec.key.integer == kExtFromAddress) {
        for (const Reference& x : *refs) t.entries_.push_back(x.to);
      } else {
        for (Reference& x : *refs) entry(t.from_, x.from).push_back(std::move(x));
      }
      return true;
    });
    if (!r) return std::unexpected(r.error());
    if (problem) return std::unexpected(*problem);
    return {};
  }();
  if (auto r = to_read.get(); !r) return std::unexpected(r.error());
  if (!from_read) return std::unexpected(from_read.error());
  return t;
}

std::vector<Address> ReferenceTable::apply(const Program& program, const db::Changes& changes) {
  std::set<Address> to_changed;
  std::set<std::int64_t> from_keys, to_keys;
  std::map<std::int64_t, std::vector<const db::RecordChange*>> big_rows, from_big_rows;
  const auto hex_key = [](std::string_view text) { return static_cast<std::int64_t>(std::strtoull(std::string(text).c_str(), nullptr, 16)); };
  for (const db::RecordChange& change : changes.records) {
    if (change.table == "FROM REFS") {
      from_keys.insert(change.key.integer);
    } else if (change.table == "TO REFS") {
      to_keys.insert(change.key.integer);
    } else if (change.table.starts_with("FromBigRefList_")) {
      const std::int64_t key = hex_key(std::string_view(change.table).substr(15));
      from_keys.insert(key);
      from_big_rows[key].push_back(&change);
    } else if (change.table.starts_with("BigRefList_")) {
      const std::int64_t key = hex_key(std::string_view(change.table).substr(11));
      to_keys.insert(key);
      big_rows[key].push_back(&change);
    }
  }
  std::map<std::int64_t, const db::RecordChange*> last_from, last_to;
  for (const db::RecordChange& change : changes.records) {
    if (change.table == "FROM REFS") last_from[change.key.integer] = &change;
    if (change.table == "TO REFS") last_to[change.key.integer] = &change;
  }
  const auto find_record = [](const std::map<std::int64_t, const db::RecordChange*>& last, std::int64_t key) {
    const auto it = last.find(key);
    return it != last.end() ? it->second->after : std::nullopt;
  };
  for (const std::int64_t key : from_keys) {
    std::optional<db::Record> rec = find_record(last_from, key);
    if (key == kExtFromAddress) {
      ++entries_version_;
      // Rows only added to a long list add to what's known: a loader adds every exported function.
      const auto head = last_from.find(key);
      if (rec && head != last_from.end() && head->second->before && head->second->before->values.at(1).null && rec->values.at(1).null &&
          std::ranges::all_of(from_big_rows[key], [](const db::RecordChange* row) { return !row->before && row->after; })) {
        for (const db::RecordChange* row : from_big_rows[key]) entries_.push_back(program.decode(row->after->values.at(0).integer));
        continue;
      }
      ++entries_reset_;
      std::erase_if(entries_, [](const Address&) { return true; });
      if (rec) {
        if (auto refs = read_from_list(program, *rec)) {
          for (const Reference& x : *refs) entries_.push_back(x.to);
        }
      }
      continue;
    }
    const Address at = program.decode(key);
    if (auto it = from_.find(at); it != from_.end()) {
      for (const Reference& x : it->second) to_changed.insert(x.to);
      from_.erase(it);
    }
    if (!rec) continue;
    auto refs = read_from_list(program, *rec);
    if (!refs || refs->empty()) continue;
    for (const Reference& x : *refs) to_changed.insert(x.to);
    from_[at] = std::move(*refs);
  }
  for (const std::int64_t key : to_keys) {
    const Address at = program.decode(key);
    to_changed.insert(at);
    std::optional<db::Record> rec = find_record(last_to, key);
    // What's added to a long list is added to what's known of it: an address everything calls
    // would otherwise be read again each time.
    const auto head = last_to.find(key);
    const auto known = to_.find(at);
    if (rec && known != to_.end() && head != last_to.end() && head->second->before && head->second->before->values.at(1).null && rec->values.at(1).null &&
        std::ranges::all_of(big_rows[key], [](const db::RecordChange* row) { return !row->before && row->after; })) {
      for (const db::RecordChange* row : big_rows[key]) {
        const std::vector<db::Value>& v = row->after->values;
        const std::int64_t from_key = v.at(0).integer;
        known->second.push_back({from_key == kExtFromAddress ? Address{} : program.decode(from_key), static_cast<int>(v.at(3).integer), static_cast<int>(v.at(2).integer) & 0xff});
      }
      levels_[at] = rec->values.size() > 2 ? static_cast<int>(rec->values[2].integer) : 0;
      continue;
    }
    to_.erase(at);
    levels_.erase(at);
    if (!rec) continue;
    levels_[at] = rec->values.size() > 2 ? static_cast<int>(rec->values[2].integer) : 0;
    if (auto list = read_to_list(program, *rec)) to_[at] = std::move(*list);
  }
  return {to_changed.begin(), to_changed.end()};
}

}  // namespace geryon::program
