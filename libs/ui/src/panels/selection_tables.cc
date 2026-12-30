#include "selection_tables.hh"

#include <QString>
#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::ui {

namespace {

using program::Address;

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString address_text(Address a) { return qs(program::ghidra_address_string(a)); }

/// A column's text made once per row, as sorting asks for it again and again.
std::function<QString(int)> cached(std::size_t rows, std::function<QString(int)> make) {
  auto cache = std::make_shared<std::vector<std::optional<QString>>>(rows);
  return [cache, make = std::move(make)](int r) {
    auto& slot = (*cache)[static_cast<std::size_t>(r)];
    if (!slot) slot = make(r);
    return *slot;
  };
}

QString hex_bytes(const std::vector<std::uint8_t>& bytes, std::size_t most = 16) {
  QString out;
  for (std::size_t i = 0; i < bytes.size() && i < most; ++i) {
    if (i != 0) out += QLatin1Char(' ');
    out += QStringLiteral("%1").arg(bytes[i], 2, 16, QLatin1Char('0'));
  }
  if (bytes.size() > most) out += QStringLiteral(" …");
  return out;
}

QString label_at(listing::ListingModel& model, Address a) {
  if (const program::Symbol* s = model.primary_symbol(a)) return qs(model.symbols().shown_name(*s));
  return model.has_dynamic_symbol(a) ? qs(model.dynamic_name(a)) : QString();
}

QString function_at(listing::ListingModel& model, Address a) {
  const program::Function* f = model.function_containing(a);
  return f == nullptr ? QString() : qs(model.symbols().shown_name(*f->symbol));
}

}  // namespace

TableRows selection_unit_rows(listing::ListingModel& model, const program::AddressSet& set, std::size_t most, std::size_t& left_out) {
  auto units = std::make_shared<std::vector<Address>>();
  left_out = 0;
  for (const program::AddressSet::Range& r : set.ranges()) {
    Address at = model.containing(r.first).value_or(r.first);
    while (!(r.last < at)) {
      if (units->size() < most) {
        units->push_back(at);
      } else {
        ++left_out;
      }
      const Address end = model.unit_end(at);
      if (end.offset >= end.space->max_offset() || end < at) break;
      at = Address{end.space, end.offset + 1};
    }
  }
  listing::ListingModel* m = &model;
  const std::size_t n = units->size();
  const auto unit = [units](int r) { return (*units)[static_cast<std::size_t>(r)]; };
  TableRows rows;
  rows.count = static_cast<int>(n);
  rows.address = [unit](int r) { return std::optional<Address>(unit(r)); };
  rows.stretch = "code_unit";
  rows.all_columns = true;
  rows.columns.emplace_back("location", QObject::tr("Location"), [unit](int r) { return address_text(unit(r)); }, [unit](int a, int b) { return unit(a) < unit(b); }, false, true);
  rows.columns.emplace_back("label", QObject::tr("Label"), cached(n, [m, unit](int r) { return label_at(*m, unit(r)); }));
  rows.columns.emplace_back("code_unit", QObject::tr("Code Unit"), cached(n, [m, unit](int r) { return qs(m->code_unit_text(unit(r))); }), std::function<bool(int, int)>(), false, true);
  rows.columns.emplace_back("bytes", QObject::tr("Bytes"), cached(n, [m, unit](int r) {
    const Address at = unit(r);
    const Address end = m->unit_end(at);
    return hex_bytes(m->bytes(at, static_cast<int>(std::min<std::uint64_t>(end.offset - at.offset + 1, 64))));
  }), std::function<bool(int, int)>(), false, true);
  rows.columns.emplace_back("function", QObject::tr("Function"), cached(n, [m, unit](int r) { return function_at(*m, unit(r)); }));
  return rows;
}

TableRows selection_range_rows(listing::ListingModel& model, const program::AddressSet& set, std::uint64_t min_length, std::size_t most, std::size_t& left_out) {
  auto ranges = std::make_shared<std::vector<program::AddressSet::Range>>();
  left_out = 0;
  for (const program::AddressSet::Range& r : set.ranges()) {
    if (r.last.offset - r.first.offset + 1 < min_length) continue;
    if (ranges->size() < most) {
      ranges->push_back(r);
    } else {
      ++left_out;
    }
  }
  listing::ListingModel* m = &model;
  const std::size_t n = ranges->size();
  const auto range = [ranges](int r) -> const program::AddressSet::Range& { return (*ranges)[static_cast<std::size_t>(r)]; };
  const auto length = [range](int r) { return range(r).last.offset - range(r).first.offset + 1; };
  TableRows rows;
  rows.count = static_cast<int>(n);
  rows.address = [range](int r) { return std::optional<Address>(range(r).first); };
  rows.stretch = "code_unit";
  rows.all_columns = true;
  rows.columns.emplace_back("start", QObject::tr("Start"), [range](int r) { return address_text(range(r).first); }, [range](int a, int b) { return range(a).first < range(b).first; }, false,
                            true);
  rows.columns.emplace_back("end", QObject::tr("End"), [range](int r) { return address_text(range(r).last); }, [range](int a, int b) { return range(a).last < range(b).last; }, false, true);
  rows.columns.emplace_back("length", QObject::tr("Length"), [length](int r) { return QString::number(length(r)); }, [length](int a, int b) { return length(a) < length(b); }, true);
  rows.columns.emplace_back("same", QObject::tr("Identical Bytes"), cached(n, [m, range, length](int r) {
    // Every byte the same value (a run of fill); read a slice at a time.
    constexpr std::uint64_t kSlice = 1 << 16;
    std::optional<std::uint8_t> first;
    for (std::uint64_t done = 0; done < length(r); done += kSlice) {
      const Address at{range(r).first.space, range(r).first.offset + done};
      const std::vector<std::uint8_t> bytes = m->bytes(at, static_cast<int>(std::min(kSlice, length(r) - done)));
      if (bytes.empty()) return QString();
      if (!first) first = bytes.front();
      if (std::ranges::any_of(bytes, [&](std::uint8_t b) { return b != *first; })) return QObject::tr("no");
    }
    return QObject::tr("yes (%1)").arg(*first, 2, 16, QLatin1Char('0'));
  }));
  const auto refs_to = cached(n, [m, range](int r) { return QString::number(m->references_to(range(r).first).size()); });
  rows.columns.emplace_back("refs_to", QObject::tr("Refs To"), refs_to, [refs_to](int a, int b) { return refs_to(a).toLongLong() < refs_to(b).toLongLong(); }, true);
  const auto refs_from = cached(n, [m, range](int r) {
    // From the range's code units: a long run of data is counted a unit at a time, up to a bound.
    std::size_t count = 0, seen = 0;
    Address at = m->containing(range(r).first).value_or(range(r).first);
    while (!(range(r).last < at) && seen++ < 100'000) {
      count += m->references_from(at).size();
      const Address end = m->unit_end(at);
      if (end.offset >= end.space->max_offset() || end < at) break;
      at = Address{end.space, end.offset + 1};
    }
    return QString::number(count);
  });
  rows.columns.emplace_back("refs_from", QObject::tr("Refs From"), refs_from, [refs_from](int a, int b) { return refs_from(a).toLongLong() < refs_from(b).toLongLong(); }, true);
  rows.columns.emplace_back("block", QObject::tr("Block"), cached(n, [m, range](int r) {
    const program::MemoryBlock* b = m->program().block_at(range(r).first);
    return b == nullptr ? QString() : qs(b->name);
  }));
  rows.columns.emplace_back("code_unit", QObject::tr("Code Unit"), cached(n, [m, range](int r) { return qs(m->code_unit_text(m->containing(range(r).first).value_or(range(r).first))); }), std::function<bool(int, int)>(),
                            false, true);
  return rows;
}

}  // namespace geryon::ui
