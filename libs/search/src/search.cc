#include "geryon/search/search.hh"

#include <algorithm>
#include <map>

#include "geryon/program/program.hh"

namespace geryon::search {

using program::AddressSet;

namespace {

AddressSet regions_of(const program::Program& program, Regions regions, bool initialized) {
  if (initialized) {
    const AddressSet loaded = program.loaded_and_initialized();
    if (regions == Regions::Loaded) return loaded;
    AddressSet all = program.all_initialized();
    if (regions == Regions::All) return all;
    all.remove(loaded);
    return all;
  }
  AddressSet out;
  for (const program::MemoryBlock& b : program.blocks()) {
    const bool loaded = b.start.space != nullptr && b.start.space->is_loaded();
    if ((loaded && regions != Regions::Other) || (!loaded && regions != Regions::Loaded)) out.add(b.start, b.end());
  }
  return out;
}

AddressSet within(AddressSet set, const Scope& scope) {
  if (scope.within) return set.intersection(*scope.within);
  return set;
}

}  // namespace

AddressSet memory_in(const program::Program& program, const Scope& scope) { return within(regions_of(program, scope.regions, true), scope); }

AddressSet addresses_in(const program::Program& program, const Scope& scope) { return within(regions_of(program, scope.regions, false), scope); }

void Search::run() {
  while (step(std::chrono::milliseconds(1000))) {
  }
}

std::vector<Match> combine(const std::vector<Match>& a, const std::vector<Match>& b, Combine how) {
  if (how == Combine::Replace) return b;
  std::map<program::Address, Match> out;
  const auto keyed = [](const std::vector<Match>& from) {
    std::map<program::Address, const Match*> m;
    for (const Match& x : from) m.emplace(x.address, &x);
    return m;
  };
  const auto ka = keyed(a), kb = keyed(b);
  const auto longer = [](const Match* there, const Match* other) { return other->length > there->length ? other : there; };
  switch (how) {
    case Combine::Replace: break;
    case Combine::Union:
      for (const auto& [at, m] : ka) out.emplace(at, *m);
      for (const auto& [at, m] : kb) {
        auto it = out.find(at);
        if (it == out.end()) {
          out.emplace(at, *m);
        } else if (m->length > it->second.length) {
          it->second = *m;
        }
      }
      break;
    case Combine::Intersect:
      for (const auto& [at, m] : ka) {
        if (auto it = kb.find(at); it != kb.end()) out.emplace(at, *longer(m, it->second));
      }
      break;
    case Combine::Xor:
      for (const auto& [at, m] : ka) {
        if (!kb.contains(at)) out.emplace(at, *m);
      }
      for (const auto& [at, m] : kb) {
        if (!ka.contains(at)) out.emplace(at, *m);
      }
      break;
    case Combine::AMinusB:
      for (const auto& [at, m] : ka) {
        if (!kb.contains(at)) out.emplace(at, *m);
      }
      break;
    case Combine::BMinusA:
      for (const auto& [at, m] : kb) {
        if (!ka.contains(at)) out.emplace(at, *m);
      }
      break;
  }
  std::vector<Match> v;
  v.reserve(out.size());
  for (auto& [at, m] : out) v.push_back(std::move(m));
  return v;
}

}  // namespace geryon::search
