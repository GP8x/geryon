#pragma once

// PdbAddressManager and PdbAddressCalculator: a symbol's segment and offset as a program address.
// The segments come from the DBI's section headers (with the OMAP where there is one), else its
// segment map, else the program's memory blocks.

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/pdb/dbi.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::analysis::pdb {

/// An address a symbol gives: a real one, or one of the manager's markers (BAD_ADDRESS,
/// ZERO_ADDRESS and EXTERNAL_ADDRESS), which isInvalidAddress turns away.
struct PdbAddress {
  enum class Kind : std::uint8_t { Real, Bad, Zero, External, Null };  ///< Null: a remap to nothing
  Kind kind = Kind::Bad;
  program::Address address;  ///< Real

  [[nodiscard]] static PdbAddress real(program::Address a) { return {Kind::Real, a}; }
  /// Address.toString: "NO ADDRESS", "EXTERNAL:00000001" and so on for the markers.
  [[nodiscard]] std::string str() const;
  friend bool operator==(const PdbAddress& a, const PdbAddress& b) { return a.kind == b.kind && (a.kind != Kind::Real || a.address == b.address); }
};

/// Address.add: a JavaError (AddressOutOfBoundsException) past the end of the space.
[[nodiscard]] program::Address add(program::Address a, std::int64_t displacement);

class AddressManager {
 public:
  /// initialize: the calculator (a PdbError where there's none) and the remap's markers.
  void initialize(const formats::pdb::Pdb& pdb, const formats::pdb::DebugInfo* dbi, const listing::ListingModel& model, program::Address image_base);
  [[nodiscard]] bool initialized() const { return initialized_; }

  /// getAddress, with the remap where the developer option asks for it (an address put in the
  /// remap with none is Java's null), and getRawAddress.
  [[nodiscard]] PdbAddress address(int segment, std::int64_t offset, bool remap) const;
  [[nodiscard]] PdbAddress raw_address(int segment, std::int64_t offset) const;
  /// witnessSymbolNameAtAddress, for a memory address: Java looks the name up among the program's
  /// symbols by a key no name matches, so it finds none, and the address is remapped to null.
  void witness(const PdbAddress& at);

 private:
  struct Segment {
    std::int64_t start = 0, length = 0;
  };
  std::vector<Segment> segments_;
  std::optional<std::map<std::uint32_t, std::uint32_t>> omap_;
  program::Address image_base_;
  bool initialized_ = false;
  // remapAddressByAddress (its markers only ever map to themselves), by the address's text.
  std::map<std::string, std::optional<PdbAddress>> remap_;
};

}  // namespace geryon::analysis::pdb
