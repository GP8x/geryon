#include "geryon/program/pending_bytes.hh"

#include <algorithm>

namespace geryon::program {

void PendingBytes::write(Address at, std::span<const std::byte> bytes) {
  if (bytes.empty()) return;
  const std::uint64_t end = at.offset + bytes.size();  // one past
  if (end < at.offset) return;                          // wraps: write_bytes refuses it first
  // The runs it touches or meets, merged into one with it.
  std::uint64_t first = at.offset, last = end;
  auto it = runs_.lower_bound(at);
  if (it != runs_.begin()) {
    auto before = std::prev(it);
    if (before->first.space == at.space && before->first.offset + before->second.size() >= at.offset) it = before;
  }
  std::vector<std::pair<Address, std::vector<std::byte>>> merged;
  while (it != runs_.end() && it->first.space == at.space && it->first.offset <= end) {
    first = std::min(first, it->first.offset);
    last = std::max(last, it->first.offset + it->second.size());
    merged.emplace_back(it->first, std::move(it->second));
    it = runs_.erase(it);
  }
  std::vector<std::byte> run(static_cast<std::size_t>(last - first));
  for (const auto& [start, old] : merged) std::ranges::copy(old, run.begin() + static_cast<std::ptrdiff_t>(start.offset - first));
  std::ranges::copy(bytes, run.begin() + static_cast<std::ptrdiff_t>(at.offset - first));
  runs_.emplace(Address{at.space, first}, std::move(run));
}

void PendingBytes::overlay(Address at, std::span<std::byte> window) const {
  if (runs_.empty() || window.empty()) return;
  const std::uint64_t end = at.offset + window.size();  // one past
  auto it = runs_.upper_bound(at);
  if (it != runs_.begin()) --it;
  for (; it != runs_.end(); ++it) {
    if (it->first.space != at.space) {
      if (at < it->first) break;
      continue;
    }
    const std::uint64_t run_first = it->first.offset, run_end = run_first + it->second.size();
    if (run_first >= end) break;
    const std::uint64_t from = std::max(run_first, at.offset), to = std::min(run_end, end);
    for (std::uint64_t o = from; o < to; ++o) window[static_cast<std::size_t>(o - at.offset)] = it->second[static_cast<std::size_t>(o - run_first)];
  }
}

}  // namespace geryon::program
