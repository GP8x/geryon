#include "pdb/addresses.hh"

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "pdb/applicator_internal.hh"

namespace geryon::analysis::pdb {

namespace fp = formats::pdb;

std::string PdbAddress::str() const {
  switch (kind) {
    case Kind::Real: return program::ghidra_address_string(address);
    case Kind::Bad: return "NO ADDRESS";
    case Kind::Zero: return "EXTERNAL:00000000";
    case Kind::External: return "EXTERNAL:00000001";
    case Kind::Null: return "null";
  }
  return {};
}

program::Address add(program::Address a, std::int64_t displacement) {
  const std::uint64_t max = a.space->max_offset();
  const bool out = displacement >= 0 ? static_cast<std::uint64_t>(displacement) > max - a.offset : static_cast<std::uint64_t>(-displacement) > a.offset;
  if (out) {
    throw JavaError("ghidra.program.model.address.AddressOutOfBoundsException",
                    "Address Overflow in add: " + program::ghidra_address_string(a) + " + 0x" + [&] {
                      char buf[24];
                      std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(displacement));
                      return std::string(buf);
                    }());
  }
  return {a.space, a.offset + static_cast<std::uint64_t>(displacement)};
}

void AddressManager::initialize(const fp::Pdb& pdb, const fp::DebugInfo* dbi, const listing::ListingModel& model, program::Address image_base) {
  image_base_ = image_base;
  // PdbAddressCalculator.chooseAddressCalculator. The PE/COFF sections of the linker module never
  // count: they're looked for before the linker module is known, and that look is kept.
  bool chosen = false;
  const auto from_headers = [&](const std::vector<fp::ImageSectionHeader>& headers) {
    for (const fp::ImageSectionHeader& h : headers) segments_.push_back({h.virtual_address, h.raw_data_size});
    chosen = true;
  };
  if (dbi != nullptr && dbi->is_new()) {
    if (const auto orig = dbi->image_section_headers(pdb, fp::DebugType::SectionHeaderOrig)) {
      from_headers(*orig);
      omap_ = dbi->omap_from_source(pdb);
    } else if (const auto headers = dbi->image_section_headers(pdb, fp::DebugType::SectionHeader)) {
      from_headers(*headers);
    }
  }
  if (!chosen && dbi != nullptr) {
    // SegmentMapAddressCalculator, through synthesizeSegmentInfo(segments, 0x1000, 0x1000): a
    // segment at 0 follows the one before it, aligned.
    constexpr std::int64_t kAlign = 0x1000;
    std::int64_t at = 0x1000, previous_length = 0;
    for (const fp::SegmentMapDescription& d : dbi->segment_map()) {
      if (d.offset != 0) {
        at = d.offset;
      } else {
        at += (previous_length + kAlign - 1) & -kAlign;
      }
      previous_length = d.length;
      segments_.push_back({at, d.length});
    }
    chosen = true;
  }
  if (!chosen) {
    // MemoryMapAddressCalculator.
    const auto& blocks = model.program().blocks();
    if (blocks.empty()) throw fp::PdbError("PDB: Could not create an Address Calculator");
    for (const program::MemoryBlock& b : blocks) {
      segments_.push_back({static_cast<std::int64_t>(b.start.offset - image_base.offset), static_cast<std::int64_t>(b.length)});
    }
  }

  // mapPreExistingSymbols keys its map by Symbol.getPath().toString(), a String[]'s identity text,
  // so no PDB name ever finds a symbol in it: there's nothing to keep.
  initialized_ = true;
}

PdbAddress AddressManager::address(int segment, std::int64_t offset, bool remap) const {
  const PdbAddress raw = raw_address(segment, offset);
  if (!remap || raw.kind != PdbAddress::Kind::Real) return raw;  // the markers map to themselves
  // getRemapAddressByAddress: getOrDefault, a mapping to none giving none.
  const auto it = remap_.find(raw.str());
  if (it == remap_.end()) return raw;
  return it->second ? *it->second : PdbAddress{PdbAddress::Kind::Null, {}};
}

PdbAddress AddressManager::raw_address(int segment, std::int64_t offset) const {
  // PdbAddressCalculator.getAddress.
  const int max_segment = static_cast<int>(segments_.size()) + 1;
  if (segment > max_segment) return {PdbAddress::Kind::Bad, {}};
  if (segment == 0 || segment == max_segment) return {PdbAddress::Kind::External, {}};
  if (segment < 0) {
    throw JavaError("java.lang.IndexOutOfBoundsException", "Index " + std::to_string(segment - 1) + " out of bounds for length " + std::to_string(segments_.size()));
  }
  std::int64_t rva = segments_[static_cast<std::size_t>(segment - 1)].start + offset;
  if (omap_) {
    // applyOMap: the last entry at or before it (headMap(rva + 1)), keys being unsigned ints.
    if (rva < 0) return {PdbAddress::Kind::Bad, {}};
    const auto after = rva > UINT32_MAX ? omap_->end() : omap_->upper_bound(static_cast<std::uint32_t>(rva));
    if (after == omap_->begin()) return {PdbAddress::Kind::Bad, {}};
    const auto& [from, to] = *std::prev(after);
    rva = to == 0 ? 0 : static_cast<std::int64_t>(to) + (rva - static_cast<std::int64_t>(from));
  }
  if (rva == 0) return {PdbAddress::Kind::Zero, {}};
  return PdbAddress::real(add(image_base_, rva));
}

void AddressManager::witness(const PdbAddress& at) {
  // getAddressByPreExistingSymbolName finds nothing (see initialize), so putRemapAddressByAddress
  // maps the address to null, where it isn't mapped already: its clash message can't come.
  remap_.try_emplace(at.str(), std::nullopt);
}

}  // namespace geryon::analysis::pdb
