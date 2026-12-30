#pragma once

// What the coverage fuzzers (coverage_fuzz.cc) do with an input, shared with overlays_test, which
// replays tests/fuzz/regressions/<harness>/ through it: the harnesses call only what the tests do.
// Each reader reads the input as a file of its format (drcov the auto-detecting read() too) and
// what it read is walked; an expression is parsed, written out and parsed again (which must give
// the same expression), and evaluated over small sets.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "geryon/formats/coverage.hh"

namespace geryon::test {

enum class CoverageFuzz { Drcov, ModuleOffsets, Addresses, Expression };

/// Sets of 64 elements, for expressions to be evaluated over: add, remove and intersection as
/// program::AddressSet has them.
struct BitSet {
  std::uint64_t bits = 0;
  void add(const BitSet& o) { bits |= o.bits; }
  void remove(const BitSet& o) { bits &= ~o.bits; }
  [[nodiscard]] BitSet intersection(const BitSet& o) const { return {bits & o.bits}; }
};

/// Walks what a read gave, so that all of it is looked at.
inline std::size_t walk(const formats::coverage::File& f) {
  std::size_t seen = f.warnings.size() + f.columns.size() + f.flavor.size() + f.spaces.size();
  for (std::size_t i = 0; i < f.modules.size(); ++i) seen += f.modules[i].name.size() + formats::coverage::family_of(f, i);
  for (const formats::coverage::Block& b : f.blocks) {
    seen += b.size + (b.offset & 0xff);
    if (b.module >= 0 && static_cast<std::size_t>(b.module) >= f.modules.size()) __builtin_trap();  // a block of no module
    if (b.space >= 0 && static_cast<std::size_t>(b.space) >= f.spaces.size()) __builtin_trap();
  }
  return seen;
}

/// One input. What it returns only keeps the work from being optimized away.
inline std::size_t coverage_fuzz_one(CoverageFuzz kind, const std::uint8_t* data, std::size_t size) {
  namespace fc = formats::coverage;
  const std::span<const std::byte> bytes(reinterpret_cast<const std::byte*>(data), size);
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  std::size_t seen = 0;
  switch (kind) {
    case CoverageFuzz::Drcov: {
      if (const auto f = fc::read_drcov(bytes)) seen += walk(*f);
      if (const auto f = fc::read(bytes)) seen += walk(*f);
      break;
    }
    case CoverageFuzz::ModuleOffsets:
      if (const auto f = fc::read_module_offsets(text)) seen += walk(*f);
      break;
    case CoverageFuzz::Addresses:
      if (const auto f = fc::read_addresses(text)) seen += walk(*f);
      // Tenet traces are lines of text too: the usual program counters, and a named one.
      if (const auto f = fc::read_tenet(text)) seen += walk(*f);
      if (const auto f = fc::read_tenet(text, "pc")) seen += walk(*f);
      break;
    case CoverageFuzz::Expression: {
      const auto e = fc::parse_expression(text);
      if (!e) {
        seen += e.error().message.size();
        break;
      }
      // Written out and read again, it's the same expression.
      const std::string again = e->text();
      const auto reparsed = fc::parse_expression(again);
      if (again.size() <= fc::kMaxExpressionLength) {
        if (!reparsed || reparsed->nodes.size() != e->nodes.size() || reparsed->text() != again) __builtin_trap();
      }
      // Each name a set of its own elements; * all of them.
      const std::vector<std::string> names = e->names();
      std::vector<BitSet> sets(names.size());
      for (std::size_t i = 0; i < names.size(); ++i) sets[i].bits = (std::uint64_t{0x9e3779b97f4a7c15} * (i + 1)) ^ (names[i].size() * 0x51u);
      const auto lookup = [&](std::string_view name) -> const BitSet* {
        for (std::size_t i = 0; i < names.size(); ++i) {
          if (names[i] == name) return &sets[i];
        }
        return nullptr;
      };
      const auto all = [&] {
        BitSet u;
        for (const BitSet& s : sets) u.add(s);
        return u;
      };
      const auto value = fc::evaluate<BitSet>(*e, lookup, all);
      if (!value) __builtin_trap();  // every name it uses has a set
      seen += static_cast<std::size_t>(value->bits & 0xff) + names.size();
      break;
    }
  }
  return seen;
}

}  // namespace geryon::test
