#include "geryon/program/program_context.hh"

#include <algorithm>
#include <set>
#include <string_view>

#include "geryon/db/writer.hh"
#include "geryon/program/program.hh"

namespace geryon::program {

namespace {

constexpr std::string_view kPrefix = "Range Map - Register_";

}  // namespace

Result<ProgramContext> ProgramContext::load(const Program& program) {
  ProgramContext c;
  c.program_ = &program;
  const RegisterModel& regs = program.registers();
  // "Range Map - Register_<name>": key = range start; the range end and the value.
  const db::Database& d = program.db();
  for (const auto& table : d.tables()) {
    if (table.is_index() || !table.name.starts_with(kPrefix)) continue;
    const Register* reg = regs.find(std::string_view(table.name).substr(kPrefix.size()));
    if (reg == nullptr || !regs.is_base(*reg)) continue;
    std::map<Address, Range> ranges;
    auto r = d.scan(table, [&](const db::Record& rec) {
      Range s{program.decode(rec.key.integer), program.decode(rec.values.at(0).integer), {}};
      if (s.first.valid() && s.last.valid() && !rec.values.at(1).null) {
        s.bytes.assign(rec.values[1].bytes.begin(), rec.values[1].bytes.end());
        ranges.emplace(s.first, std::move(s));
      }
      return true;
    });
    if (!r) return std::unexpected(r.error());
    if (!ranges.empty()) c.stored_[reg->base] = std::move(ranges);
  }
  c.find_with_values();
  return c;
}

void ProgramContext::apply(const db::Changes& changes) {
  const RegisterModel& regs = program_->registers();
  bool came_or_went = false;
  for (const db::RecordChange& change : changes.records) {
    if (!change.table.starts_with(kPrefix)) continue;
    const Register* reg = regs.find(std::string_view(change.table).substr(kPrefix.size()));
    if (reg == nullptr || !regs.is_base(*reg)) continue;
    const auto was = stored_.find(reg->base);
    if (change.before && was != stored_.end()) {
      was->second.erase(program_->decode(change.key.integer));
      if (was->second.empty()) {
        stored_.erase(was);
        came_or_went = true;
      }
    }
    if (change.after && !change.after->values.at(1).null) {
      Range s{program_->decode(change.key.integer), program_->decode(change.after->values.at(0).integer), {}};
      if (!s.first.valid() || !s.last.valid()) continue;
      s.bytes.assign(change.after->values[1].bytes.begin(), change.after->values[1].bytes.end());
      const auto [ranges, added] = stored_.try_emplace(reg->base);
      came_or_went = came_or_went || added;
      ranges->second.insert_or_assign(s.first, std::move(s));
    }
  }
  if (came_or_went) find_with_values();
}

void ProgramContext::find_with_values() {
  const RegisterModel& regs = program_->registers();
  // computeRegistersWithValues, then HashSet's order: by bucket (Register.hashCode is the
  // register's offset, spread as HashMap.hash does), then by insertion.
  std::set<int> defaults;
  for (const Register& r : regs.all()) {
    if (program_->has_context_default(r)) defaults.insert(r.base);
  }
  std::vector<const Register*> set;
  for (const Register& r : regs.all()) {
    if (stored_.contains(r.base) || defaults.contains(r.base)) set.push_back(&r);
  }
  with_values_in_order_ = set;
  std::size_t capacity = 16;
  while (static_cast<double>(set.size()) > static_cast<double>(capacity) * 0.75) capacity *= 2;
  const auto bucket = [&](const Register* r) {
    const auto h = static_cast<std::uint32_t>(static_cast<std::int32_t>(r->offset));
    return (h ^ (h >> 16)) & static_cast<std::uint32_t>(capacity - 1);
  };
  std::ranges::stable_sort(set, {}, bucket);
  with_values_ = std::move(set);
}

std::optional<RegisterValue> ProgramContext::stored(const Register& reg, Address a) const {
  auto it = stored_.find(reg.base);
  if (it == stored_.end()) return std::nullopt;
  const auto& ranges = it->second;
  auto r = ranges.upper_bound(a);
  if (r == ranges.begin()) return std::nullopt;
  const Range& range = std::prev(r)->second;
  if (range.first.space != a.space || a.offset > range.last.offset) return std::nullopt;
  const RegisterModel& regs = program_->registers();
  return RegisterValue(reg, regs.base(reg), range.bytes);
}

std::vector<std::pair<Address, Address>> ProgramContext::ranges(const Register& reg) const {
  std::vector<std::pair<Address, Address>> out;
  const auto it = stored_.find(reg.base);
  if (it == stored_.end()) return out;
  const RegisterModel& regs = program_->registers();
  for (const auto& [first, range] : it->second) {
    if (RegisterValue(reg, regs.base(reg), range.bytes).has_value()) out.emplace_back(range.first, range.last);
  }
  return out;
}

std::pair<Address, Address> ProgramContext::range_containing(const Register& reg, Address a) const {
  auto it = stored_.find(reg.base);
  if (it == stored_.end() || it->second.empty()) return {a, a};
  std::pair<Address, Address> out{Address{a.space, 0}, Address{a.space, a.space->max_offset()}};
  const auto& ranges = it->second;
  auto after = ranges.upper_bound(a);
  if (after != ranges.begin()) {
    const Range& before = std::prev(after)->second;
    if (before.first.space == a.space) {
      if (a.offset <= before.last.offset) return {before.first, before.last};
      out.first.offset = before.last.offset + 1;
    }
  }
  if (after != ranges.end() && after->first.space == a.space) out.second.offset = after->first.offset - 1;
  return out;
}

std::optional<RegisterValue> ProgramContext::default_value(const Register& reg, Address a) const {
  return program_->default_context(reg, a);
}

std::optional<RegisterValue> ProgramContext::value(const Register& reg, Address a) const {
  std::optional<RegisterValue> s = stored(reg, a);
  if (s && s->has_value()) return s;
  if (auto d = default_value(reg, a)) return s ? d->combine(*s) : *d;
  return s;
}

}  // namespace geryon::program
