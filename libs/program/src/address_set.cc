#include "geryon/program/address_set.hh"

#include <algorithm>
#include <iterator>

namespace geryon::program {

namespace {

/// Whether `b` starts at or before the address after `a`: they overlap or touch.
bool touches(const Address& a, const Address& b) {
  if (a.space != b.space) return false;
  return b.offset <= a.offset || b.offset - a.offset == 1;
}

}  // namespace

void AddressSet::add(Address first, Address last) {
  if (last < first) return;
  // The ranges it touches merge into it: the one before, and those starting within it.
  auto it = ranges_.upper_bound(first);
  if (it != ranges_.begin()) {
    auto before = std::prev(it);
    if (touches(before->second, first)) {
      first = before->first;
      if (last < before->second) last = before->second;
      it = ranges_.erase(before);
    }
  }
  while (it != ranges_.end() && touches(last, it->first)) {
    if (last < it->second) last = it->second;
    it = ranges_.erase(it);
  }
  ranges_.emplace(first, last);
}

void AddressSet::add(const AddressSet& other) {
  for (const auto& [first, last] : other.ranges_) add(first, last);
}

void AddressSet::remove(Address first, Address last) {
  if (last < first) return;
  auto it = ranges_.upper_bound(first);
  if (it != ranges_.begin()) --it;
  while (it != ranges_.end() && !(last < it->first)) {
    const Address from = it->first, to = it->second;
    if (to < first) {
      ++it;
      continue;
    }
    it = ranges_.erase(it);
    if (from < first) ranges_.emplace(from, Address{first.space, first.offset - 1});
    if (last < to) ranges_.emplace(Address{last.space, last.offset + 1}, to);
  }
}

void AddressSet::remove(const AddressSet& other) {
  for (const auto& [first, last] : other.ranges_) remove(first, last);
}

std::optional<AddressSet::Range> AddressSet::range_from(Address a) const {
  auto it = ranges_.upper_bound(a);
  if (it != ranges_.begin()) {
    auto before = std::prev(it);
    if (!(before->second < a)) return Range{before->first, before->second};
  }
  if (it == ranges_.end()) return std::nullopt;
  return Range{it->first, it->second};
}

std::optional<Address> AddressSet::last_below(Address a) const {
  auto it = ranges_.lower_bound(a);  // the first range starting at a or later
  if (it == ranges_.begin()) return std::nullopt;
  --it;
  if (it->second < a) return it->second;
  return Address{a.space, a.offset - 1};  // a range holding a, starting below it
}

std::optional<Address> AddressSet::step(Address at, Address unit_last, bool forward, bool ends) const {
  auto it = ranges_.upper_bound(at);  // the first range starting after `at`
  if (forward) {
    if (it != ranges_.begin()) {
      const auto holding = std::prev(it);
      // In a range: its end first, if that's a stop and the cursor isn't on it already.
      if (!(holding->second < at) && ends && holding->second != at && holding->second != unit_last) return holding->second;
    }
    if (it == ranges_.end()) return std::nullopt;
    return it->first;
  }
  if (it == ranges_.begin()) return std::nullopt;
  --it;  // the range starting at `at` or before it
  if (!(it->second < at)) {
    if (it->first != at) return it->first;  // inside it: its start
    if (it == ranges_.begin()) return std::nullopt;
    --it;
  }
  return ends ? it->second : it->first;
}

bool AddressSet::contains(Address a) const {
  auto it = ranges_.upper_bound(a);
  if (it == ranges_.begin()) return false;
  --it;
  return !(it->second < a);
}

bool AddressSet::contains(Address first, Address last) const {
  // Ranges are merged where they touch, so one holds both ends or the range isn't all there.
  if (last < first) return false;
  auto it = ranges_.upper_bound(first);
  if (it == ranges_.begin()) return false;
  --it;
  return !(it->second < last);
}

bool AddressSet::intersects(Address first, Address last) const {
  auto it = ranges_.upper_bound(last);
  if (it == ranges_.begin()) return false;
  --it;
  return !(it->second < first);
}

AddressSet AddressSet::intersection(const AddressSet& other) const {
  AddressSet out;
  auto a = ranges_.begin();
  auto b = other.ranges_.begin();
  while (a != ranges_.end() && b != other.ranges_.end()) {
    const Address from = std::max(a->first, b->first);
    const Address to = std::min(a->second, b->second);
    if (!(to < from)) out.add(from, to);
    if (a->second < b->second) {
      ++a;
    } else {
      ++b;
    }
  }
  return out;
}

std::uint64_t AddressSet::count() const {
  std::uint64_t n = 0;
  for (const auto& [first, last] : ranges_) n += last.offset - first.offset + 1;
  return n;
}

std::vector<AddressSet::Range> AddressSet::ranges() const {
  std::vector<Range> out;
  out.reserve(ranges_.size());
  for (const auto& [first, last] : ranges_) out.push_back({first, last});
  return out;
}

}  // namespace geryon::program
