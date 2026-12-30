// CondenseFillerBytesAnalyzer: the undefined bytes after functions, as alignment.

#include <algorithm>
#include <cstdio>
#include <cstdlib>

#include "analyzers.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;

class CondenseFillerBytes final : public Analyzer {
 public:
  CondenseFillerBytes() : Analyzer("Condense Filler Bytes", "This analyzer finds filler bytes between functions and collapses them", AnalyzerType::Byte) {
    set_priority(priority::kDataTypePropagation + 5);
    set_prototype();
    add_option({"Minimum number of sequential bytes", std::int64_t{1}, "Enter the minimum number of sequential bytes to collapse"});
    add_option({"Filler Value", std::string("Auto"), "Enter filler byte to search for and collapse (Examples:  0, 00, 90, cc).  \"Auto\" will make the program determine the value (by greatest count)."});
  }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet&) override {
    listing::ListingModel& model = manager.model();
    std::optional<std::uint8_t> filler;
    const std::string wanted = option_text("Filler Value");
    if (wanted == "Auto" || wanted == "auto" || wanted == "AUTO") {
      filler = most_frequent(model);
      if (!filler) return false;
    } else {
      filler = static_cast<std::uint8_t>(std::strtol(wanted.c_str(), nullptr, 16));
    }
    const int minimum = static_cast<int>(option_int("Minimum number of sequential bytes"));
    auto alignment = manager.editor().builtin_type("Alignment");
    if (!alignment) return std::unexpected(alignment.error());
    std::vector<Address> starts;
    for (const auto& [entry, function] : model.functions().entries()) {
      if (function->body.empty()) continue;
      const Address end = function->body.back().second;
      starts.push_back(Address{end.space, end.offset + 1});
    }
    for (const Address start : starts) {
      if (manager.monitor().canceled()) break;
      if (!undefined_at(model, start)) continue;
      const std::vector<std::uint8_t> head = model.bytes(start, minimum);
      if (static_cast<int>(head.size()) != minimum || std::ranges::any_of(head, [&](std::uint8_t b) { return b != *filler; })) continue;
      int length = 1;
      for (Address next{start.space, start.offset + 1}; undefined_at(model, next) && byte_at(model, next) == filler; ++next.offset) ++length;
      auto r = manager.step("Condense Filler Bytes", [&] { return manager.editor().create_data(start, *alignment, model, false, length); });
      if (!r) manager.log(name(), "Unable to condense filler bytes (bad filler value?) at " + program::ghidra_address_string(start));
    }
    return true;
  }

 private:
  [[nodiscard]] static bool undefined_at(listing::ListingModel& model, Address a) {
    return model.program().block_at(a) != nullptr && !model.defined_unit(a);
  }

  [[nodiscard]] static std::optional<std::uint8_t> byte_at(listing::ListingModel& model, Address a) {
    const auto b = model.bytes(a, 1);
    return b.empty() ? std::nullopt : std::optional(b[0]);
  }

  // determineFillerValue. Ties go as a HashMap of the bytes' two hex digits iterates: by bucket,
  // as the first of those seen with the most.
  [[nodiscard]] static std::optional<std::uint8_t> most_frequent(listing::ListingModel& model) {
    std::vector<std::pair<std::string, int>> seen;
    for (const auto& [entry, function] : model.functions().entries()) {
      if (function->body.empty()) continue;
      const Address end = function->body.back().second;
      const Address next{end.space, end.offset + 1};
      if (!undefined_at(model, next)) continue;
      const auto byte = byte_at(model, next);
      if (!byte) continue;
      char text[3];
      std::snprintf(text, sizeof text, "%02x", *byte);
      const auto it = std::ranges::find(seen, std::string(text), [](const auto& s) { return s.first; });
      if (it != seen.end()) {
        ++it->second;
      } else {
        seen.emplace_back(text, 1);
      }
    }
    if (seen.empty()) return std::nullopt;
    std::size_t capacity = 16;
    while (static_cast<double>(seen.size()) > static_cast<double>(capacity) * 0.75) capacity *= 2;
    const auto bucket = [&](const std::string& s) {
      std::uint32_t hash = 0;
      for (const char c : s) hash = 31 * hash + static_cast<std::uint8_t>(c);
      return (hash ^ (hash >> 16)) & (capacity - 1);
    };
    std::ranges::stable_sort(seen, {}, [&](const auto& s) { return bucket(s.first); });
    const auto best = std::ranges::max_element(seen, [](const auto& a, const auto& b) { return a.second < b.second; });
    return static_cast<std::uint8_t>(std::strtol(best->first.c_str(), nullptr, 16));
  }
};

}  // namespace

void add_filler_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<CondenseFillerBytes>()); }

}  // namespace geryon::analysis
