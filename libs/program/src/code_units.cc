#include "geryon/program/code_units.hh"

#include <algorithm>
#include <future>
#include <optional>
#include <set>

#include "geryon/base/process.hh"
#include "geryon/db/writer.hh"
#include "geryon/program/program.hh"

namespace geryon::program {

Result<CodeUnits> CodeUnits::load(const Program& program, const DataTypeManager& types, const InstructionReader& instructions) {
  // Where the units are split into parts (below): every so many instructions' address, picked as
  // they're listed.
  constexpr std::size_t kSmallest = 1 << 18;  // units a thread is worth starting for
  const std::size_t parts = std::clamp<std::size_t>(instructions.all().size() / kSmallest, 1, static_cast<std::size_t>(std::max(usable_cpus(), 1)));
  std::vector<Address> splits;
  std::vector<Address> starts;
  starts.reserve(instructions.all().size());
  for (const auto& [a, stored] : instructions.all()) {
    if (starts.size() % (instructions.all().size() / parts + 1) == 0 && !starts.empty()) splits.push_back(a);
    starts.push_back(a);
  }
  auto data = read_defined_data(program, types, std::move(starts));
  if (!data) return std::unexpected(data.error());
  CodeUnits c;
  // In address order: each goes in at the end.
  for (const DefinedData& d : *data) {
    c.data_.emplace_hint(c.data_.end(), d.address, d);
    std::set<Address>& users = c.data_by_type_[d.type];
    users.emplace_hint(users.end(), d.address);
  }
  if (const db::TableInfo* lengths = program.db().find_table("Property Map - Lengths")) {
    auto r = program.db().scan(*lengths, [&](const db::Record& rec) {
      const Address a = program.decode(rec.key.integer);
      if (a.valid()) c.lengths_[a] = static_cast<int>(rec.values.at(0).integer);
      return true;
    });
    if (!r) return std::unexpected(r.error());
  }
  // The instructions and the data merged in address order, each unit going in at the end; data
  // where both are at an address. In parts between the split addresses, each a map of its own made
  // on a thread of its own; their nodes then moved into the one map, in order.
  const auto merge = [&](std::optional<Address> from, std::optional<Address> to, std::map<Address, CodeUnit>& into) {
    const auto& all = instructions.all();
    auto ins = from ? all.lower_bound(*from) : all.begin();
    const auto ins_end = to ? all.lower_bound(*to) : all.end();
    auto dat = from ? c.data_.lower_bound(*from) : c.data_.begin();
    const auto dat_end = to ? c.data_.lower_bound(*to) : c.data_.end();
    while (ins != ins_end || dat != dat_end) {
      const bool take_data = dat != dat_end && (ins == ins_end || !(ins->first < dat->first));
      CodeUnit u;
      if (take_data) {
        if (ins != ins_end && ins->first == dat->first) ++ins;
        u.kind = CodeUnit::Kind::Data;
        u.address = dat->first;
        u.length = std::max(1, dat->second.length);
        u.data = &dat->second;
        ++dat;
      } else {
        u.kind = CodeUnit::Kind::Instruction;
        u.address = ins->first;
        u.length = std::max(1, instructions.length(ins->second));
        u.stored = &ins->second;
        ++ins;
      }
      into.emplace_hint(into.end(), u.address, u);
    }
  };
  if (splits.empty()) {
    merge(std::nullopt, std::nullopt, c.units_);
    return c;
  }
  std::vector<std::map<Address, CodeUnit>> made(splits.size() + 1);
  {
    std::vector<std::future<void>> running;
    for (std::size_t p = 1; p < made.size(); ++p) {
      running.push_back(std::async(std::launch::async, [&, p] {
        merge(splits[p - 1], p < splits.size() ? std::optional(splits[p]) : std::nullopt, made[p]);
      }));
    }
    merge(std::nullopt, splits.front(), made.front());
    for (auto& r : running) r.get();
  }
  c.units_ = std::move(made.front());
  for (std::size_t p = 1; p < made.size(); ++p) {
    while (!made[p].empty()) c.units_.insert(c.units_.end(), made[p].extract(made[p].begin()));
  }
  return c;
}

void CodeUnits::apply(const Program& program, const DataTypeManager& types, const InstructionReader& instructions, const db::Changes& changes) {
  std::set<Address> lengths;
  for (const db::RecordChange& change : changes.records) {
    if (change.table == "Instructions") {
      const Address a = program.decode(change.key.integer);
      if (!a.valid()) continue;
      const InstructionReader::Stored* stored = instructions.find(a);
      if (stored == nullptr) {
        if (const auto it = units_.find(a); it != units_.end() && it->second.is_instruction()) units_.erase(it);
        continue;
      }
      CodeUnit u;
      u.kind = CodeUnit::Kind::Instruction;
      u.address = a;
      u.length = std::max(1, instructions.length(*stored));
      u.stored = stored;
      units_.insert_or_assign(a, u);
    } else if (change.table == "Data") {
      const Address a = program.decode(change.key.integer);
      if (!a.valid()) continue;
      if (const auto it = units_.find(a); it != units_.end() && !it->second.is_instruction()) units_.erase(it);
      if (const auto it = data_.find(a); it != data_.end()) {
        if (const auto users = data_by_type_.find(it->second.type); users != data_by_type_.end()) {
          users->second.erase(a);
          if (users->second.empty()) data_by_type_.erase(users);
        }
        data_.erase(it);
      }
      if (!change.after) continue;
      data_.insert_or_assign(a, DefinedData{a, change.after->values.at(0).integer, 1});
      data_by_type_[change.after->values.at(0).integer].insert(a);
      lengths.insert(a);
    } else if (change.table == "Property Map - Lengths") {
      const Address a = program.decode(change.key.integer);
      if (!a.valid()) continue;
      if (change.after) {
        lengths_[a] = static_cast<int>(change.after->values.at(0).integer);
      } else {
        lengths_.erase(a);
      }
      lengths.insert(a);
    }
  }
  for (const Address& a : lengths) measure(program, types, a);
}

void CodeUnits::measure(const Program& program, const DataTypeManager& types, Address a) {
  const auto it = data_.find(a);
  if (it == data_.end()) return;
  DefinedData& d = it->second;
  const auto stored = lengths_.find(a);
  const auto next = units_.upper_bound(a);
  d.length = defined_data_length(program, types, a, d.type, stored != lengths_.end() ? std::optional(stored->second) : std::nullopt,
                                 next != units_.end() ? std::optional(next->first) : std::nullopt);
  CodeUnit u;
  u.kind = CodeUnit::Kind::Data;
  u.address = a;
  u.length = std::max(1, d.length);
  u.data = &d;
  units_.insert_or_assign(a, u);
}

void CodeUnits::types_changed(const Program& program, const DataTypeManager& types, const std::set<std::int64_t>* affected) {
  if (affected == nullptr) {
    for (const auto& [a, d] : data_) measure(program, types, a);
    return;
  }
  // The data of those types, in address order.
  std::set<Address> todo;
  for (const std::int64_t type : *affected) {
    if (const auto it = data_by_type_.find(type); it != data_by_type_.end()) todo.insert(it->second.begin(), it->second.end());
  }
  for (const Address& a : todo) measure(program, types, a);
}

const CodeUnit* CodeUnits::containing(Address a) const {
  auto it = units_.upper_bound(a);
  if (it == units_.begin()) return nullptr;
  const CodeUnit& u = std::prev(it)->second;
  if (u.address.space != a.space || a.offset - u.address.offset >= static_cast<std::uint64_t>(u.length)) return nullptr;
  return &u;
}

}  // namespace geryon::program
