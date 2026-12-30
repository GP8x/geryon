// CodeXmlMgr: CODE's blocks disassembled, the set of them cut to memory, each pass starting
// at the lowest address left and taking away what it made (or the instruction there, or the range).

#include <algorithm>
#include <map>

#include "sections.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

/// An AddressSet of one or more spaces: each space's ranges, sorted and apart.
class Ranges {
 public:
  void add(const std::string& space, std::uint64_t first, std::uint64_t last) {
    auto& r = spaces_[space];
    std::uint64_t a = first, b = last;
    for (auto it = r.begin(); it != r.end();) {
      if (it->second + 1 < a && it->second != UINT64_MAX) {
        ++it;
        continue;
      }
      if (b != UINT64_MAX && it->first > b + 1) break;
      a = std::min(a, it->first);
      b = std::max(b, it->second);
      it = r.erase(it);
    }
    r[a] = b;
  }
  void remove(const std::string& space, std::uint64_t first, std::uint64_t last) {
    auto found = spaces_.find(space);
    if (found == spaces_.end()) return;
    auto& r = found->second;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> kept;
    for (auto it = r.begin(); it != r.end();) {
      if (it->second < first || it->first > last) {
        ++it;
        continue;
      }
      if (it->first < first) kept.emplace_back(it->first, first - 1);
      if (it->second > last) kept.emplace_back(last + 1, it->second);
      it = r.erase(it);
    }
    for (const auto& [a, b] : kept) r[a] = b;
    if (r.empty()) spaces_.erase(found);
  }
  [[nodiscard]] bool empty() const { return spaces_.empty(); }
  [[nodiscard]] const std::map<std::string, std::map<std::uint64_t, std::uint64_t>>& spaces() const { return spaces_; }
  friend bool operator==(const Ranges&, const Ranges&) = default;

 private:
  std::map<std::string, std::map<std::uint64_t, std::uint64_t>> spaces_;
};

}  // namespace

void read_code(Context& ctx) {
  PullParser& parser = *ctx.parser;
  Ranges set;
  (void)parser.next();
  const Event* e = parser.next();
  while (e != nullptr && e->name == "CODE_BLOCK") {
    const std::string* s = e->attribute("START");
    const std::string* t = e->attribute("END");
    const auto start = ctx.addresses.parse(s), end = ctx.addresses.parse(t);
    if (!start || !end) {
      throw JavaError("ghidra.program.model.address.AddressFormatException",
                      "Incompatible Code Block Address Range: [" + (s != nullptr ? *s : "null") + "," + (t != nullptr ? *t : "null") + "]");
    }
    if (start->space != end->space) {
      throw JavaError("java.lang.IllegalArgumentException", "Start and end addresses must be in same address space!  Start " + start->str() + "   end = " + end->str());
    }
    if (start->offset > end->offset) {
      throw JavaError("java.lang.IllegalArgumentException", "Start address must be less than or equal to end address:  Start " + start->str() + "   end = " + end->str());
    }
    set.add(start->space->name, start->offset, end->offset);
    (void)parser.next();
    e = parser.next();
  }
  if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");

  // set.intersect(memory).
  Ranges memory;
  for (const BlockInfo& b : ctx.sink.blocks()) {
    if (b.length > 0) memory.add(b.start.space, b.start.offset, b.start.offset + b.length - 1);
  }
  Ranges disset;
  for (const auto& [space, ranges] : set.spaces()) {
    const auto m = memory.spaces().find(space);
    if (m == memory.spaces().end()) continue;
    for (const auto& [a, b] : ranges) {
      for (const auto& [c, d] : m->second) {
        const std::uint64_t lo = std::max(a, c), hi = std::min(b, d);
        if (lo <= hi) disset.add(space, lo, hi);
      }
    }
  }
  const auto address_of = [&](const std::string& space, std::uint64_t offset) {
    const program::AddressSpace* s = ctx.addresses.find(space);
    return XmlAddress{s, offset, std::nullopt};
  };
  // Spaces in Address.compareTo's order.
  const auto ordered = [&](const Ranges& r) {
    std::vector<std::string> names;
    for (const auto& [space, ranges] : r.spaces()) names.push_back(space);
    std::ranges::sort(names, [&](const std::string& x, const std::string& y) {
      const program::AddressSpace* a = ctx.addresses.find(x);
      const program::AddressSpace* b = ctx.addresses.find(y);
      if (a == nullptr || b == nullptr) return x < y;
      return std::is_lt(program::compare_spaces(*a, *b));
    });
    return names;
  };
  if (!(disset == set)) {
    std::string text;
    for (const std::string& space : ordered(disset)) {
      for (const auto& [a, b] : disset.spaces().at(space)) {
        text += std::string(text.empty() ? "" : " ") + "[" + address_of(space, a).str() + ", " + address_of(space, b).str() + "]";
      }
    }
    ctx.log.append("Disassembly address set changed to " + (text.empty() ? std::string("[empty]\n") : "[" + text + "]"));
  }
  try {
    while (!disset.empty()) {
      const std::string space = ordered(disset).front();
      const auto& first = *disset.spaces().at(space).begin();
      const XmlAddress start = address_of(space, first.first);
      Value::List within;
      for (const auto& [name, ranges] : disset.spaces()) {
        for (const auto& [a, b] : ranges) within.push_back(Value::object({{"address", Value::text(address_of(name, a).item())}, {"end", Value::text(address_of(name, b).item())}}));
      }
      auto r = ctx.try_apply("disassemble", {{"address", Value::text(start.item())}, {"within", Value::list(std::move(within))}});
      if (!r) throw JavaError("java.lang.IllegalArgumentException", r.error().message);
      const Value::List* made = r->as_list();
      if (made == nullptr || made->empty()) {
        const auto unit = ctx.sink.unit_containing({space, start.offset});
        if (unit && unit->instruction && unit->start == AddressValue{space, start.offset}) {
          disset.remove(space, start.offset, start.offset + unit->length - 1);
        } else {
          ctx.log.append("Expected valid Instruction at " + start.str());
          ctx.log.append("...skipping code range " + start.str() + " to " + address_of(space, first.second).str());
          disset.remove(space, first.first, first.second);
        }
        continue;
      }
      for (const Value& range : *made) {
        const Value::List* pair = range.as_list();
        if (pair == nullptr || pair->size() != 2) continue;
        const std::string* a = (*pair)[0].as_text();
        const std::string* b = (*pair)[1].as_text();
        if (a == nullptr || b == nullptr) continue;
        const auto lo = ctx.addresses.get(*a), hi = ctx.addresses.get(*b);
        if (lo && hi) disset.remove(lo->space->name, lo->offset, hi->offset);
      }
    }
  } catch (const JavaError& ex) {
    ctx.log.append(std::string("Error during disassembly: ") + ex.what());
  }
}

}  // namespace geryon::loaders::xml
