#pragma once

// The addresses an XML import reads: XmlProgramUtilities.parseAddress over the program's
// ProgramAddressFactory, the language's spaces then the overlays the import makes, each reading
// a string as Ghidra's space of that kind does.

#include <cstdint>
#include <deque>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/program/address.hh"

namespace geryon::loaders::xml {

/// An Address: a space of the language's or an overlay of the import's, the offset in bytes, and
/// for a segmented (x86 real mode) space the segment it carries.
struct XmlAddress {
  const program::AddressSpace* space = nullptr;
  std::uint64_t offset = 0;
  std::optional<std::uint32_t> segment;

  [[nodiscard]] program::Address address() const { return {space, offset}; }
  /// Address.toString().
  [[nodiscard]] std::string str() const;
  /// The change set's form of it: the space's name and the offset in hex.
  [[nodiscard]] std::string item() const;
};

class Addresses {
 public:
  explicit Addresses(const program::AddressFactory& language) : language_(language) {}

  /// ProgramAddressFactory.getAddress(String): "Stack[off]", then the default space, then every
  /// other in the factory's order; nothing where none reads it (what a space throws is swallowed).
  [[nodiscard]] std::optional<XmlAddress> get(std::string_view text) const;
  /// XmlProgramUtilities.parseAddress: nothing for none; getAddress, then what follows a "::"
  /// (so an overlay's exported "ov::ram:1000", which no space reads, lands in its base space).
  [[nodiscard]] std::optional<XmlAddress> parse(const std::string* text) const;
  /// An overlay space the import made, over `base`; the factory's last.
  const program::AddressSpace& add_overlay(std::string name, const program::AddressSpace& base);
  [[nodiscard]] const program::AddressSpace* find(std::string_view name) const;
  [[nodiscard]] const program::AddressSpace& default_space() const { return *language_.default_space(); }

 private:
  const program::AddressFactory& language_;
  std::deque<program::AddressSpace> overlays_;
};

/// AbstractAddressSpace.addNoWrap (subtractNoWrap for a negative `n`): the address `n` bytes on,
/// in the default segment; or AddressOverflowException's message where that leaves the space.
[[nodiscard]] std::expected<XmlAddress, std::string> add_no_wrap(const XmlAddress& a, std::int64_t n);

}  // namespace geryon::loaders::xml
