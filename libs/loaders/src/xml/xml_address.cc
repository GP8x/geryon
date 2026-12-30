#include "xml_address.hh"

#include <cstdio>

#include "geryon/program/symbols.hh"
#include "xml_document.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using program::AddressSpace;

// SegmentedAddressSpace: x86 real mode's 21-bit space, its last address 0x10FFEF.
constexpr std::int64_t kRealModeMax = 0x10FFEF;

/// AbstractAddressSpace's bounds: spaceSize (0 for a 64-bit space), minOffset and maxOffset.
struct Bounds {
  std::int64_t size = 0, min = 0, max = 0;
  bool is_signed = false;
};

Bounds bounds(const AddressSpace& space) {
  Bounds b;
  if (space.segmented && !space.protected_mode) {
    b.max = kRealModeMax;
    b.size = kRealModeMax + 1;
    return b;
  }
  b.is_signed = space.type == program::SpaceType::Constant || space.type == program::SpaceType::Stack;
  // unitSize << size, which is 0 for a space of 2^64 bytes as it is for a 64-bit one.
  b.size = space.bits >= 64 ? 0 : static_cast<std::int64_t>(static_cast<std::uint64_t>(space.word_size) << space.bits);
  if (b.is_signed) {
    b.max = static_cast<std::int64_t>(static_cast<std::uint64_t>(b.size - 1) >> 1);
    b.min = -b.max - 1;
  } else {
    b.max = b.size - 1;
  }
  return b;
}

/// makeValidOffset: the offset as the space keeps it, or nothing for AddressOutOfBoundsException.
std::optional<std::uint64_t> valid_offset(const AddressSpace& space, std::int64_t offset) {
  const Bounds b = bounds(space);
  if (b.size == 0) return static_cast<std::uint64_t>(offset);
  if (offset >= b.min && offset <= b.max) return static_cast<std::uint64_t>(offset);
  if (b.is_signed) {
    if (offset > b.max && offset < b.size) return static_cast<std::uint64_t>(offset - b.size);  // a negative offset, sign-extended
  } else if (offset < 0 && offset >= -b.max - 1) {
    return static_cast<std::uint64_t>(offset + b.size);  // an accidental sign extension undone
  }
  return std::nullopt;
}

int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/// new BigInteger(s, 16), its longValue when its bitLength is at most `bits`; nothing where it
/// throws (NumberFormatException) or is wider.
std::optional<std::int64_t> big_hex(std::string_view s, int bits = 64) {
  bool negative = false;
  if (!s.empty() && (s.front() == '-' || s.front() == '+')) {
    negative = s.front() == '-';
    s.remove_prefix(1);
  }
  if (s.empty()) return std::nullopt;
  // m, or for 2^64 exactly (whose negative's bitLength is 64) a flag.
  std::uint64_t m = 0;
  bool two_to_64 = false;
  for (const char c : s) {
    const int d = hex_digit(c);
    if (d < 0 || two_to_64) return std::nullopt;
    if (m > (UINT64_MAX - static_cast<unsigned>(d)) / 16) {
      if (m != std::uint64_t{1} << 60 || d != 0) return std::nullopt;
      two_to_64 = true;
    }
    m = m * 16 + static_cast<unsigned>(d);
  }
  if (two_to_64) return negative && bits >= 64 ? std::optional<std::int64_t>(0) : std::nullopt;
  if (bits < 64) {
    // bitLength: the bits of m, or of m - 1 for a negative.
    const std::uint64_t limit = std::uint64_t{1} << bits;
    if (negative ? m > limit : m >= limit) return std::nullopt;
  }
  return static_cast<std::int64_t>(negative ? ~m + 1 : m);
}

/// AbstractAddressSpace.parseString: hex, a 0x to start, a ".n" unit of a word-addressed space.
std::optional<std::int64_t> space_offset(const AddressSpace& space, std::string_view s) {
  if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
  std::int64_t mod = 0;
  if (space.word_size > 1) {
    if (const std::size_t dot = s.find('.'); dot != std::string_view::npos && dot > 0) {
      const auto unit = big_hex(s.substr(dot + 1), 8);
      if (!unit || *unit >= static_cast<std::int64_t>(space.word_size)) return std::nullopt;
      mod = *unit;
      s = s.substr(0, dot);
    }
  }
  const auto v = big_hex(s);
  if (!v) return std::nullopt;
  return static_cast<std::int64_t>(static_cast<std::uint64_t>(space.word_size) * static_cast<std::uint64_t>(*v) + static_cast<std::uint64_t>(mod));
}

/// AbstractAddressSpace.getAddress(String, true): "name:off" by the last colon, or a bare offset.
std::optional<XmlAddress> generic_address(const AddressSpace& space, std::string_view text) {
  std::string_view offset = text;
  if (const std::size_t colon = text.rfind(':'); colon != std::string_view::npos) {
    if (text.substr(0, colon) != space.name) return std::nullopt;
    offset = text.substr(colon + 1);
  }
  const auto v = space_offset(space, offset);
  if (!v) return std::nullopt;
  const auto o = valid_offset(space, *v);
  if (!o) return std::nullopt;
  return XmlAddress{&space, *o, std::nullopt};
}

/// SegmentedAddressSpace.parseString: NumericUtilities.parseHexLong, after a 0x.
std::optional<std::int64_t> segment_number(std::string_view s) {
  if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
  try {
    return numeric_parse(s, true);
  } catch (const JavaError&) {
    return std::nullopt;
  }
}

/// SegmentedAddressSpace.getAddress(String, true): "seg:off" (a segment that isn't a number
/// reads as nothing), "name:seg:off", "name:flat" or a bare flat offset.
std::optional<XmlAddress> segmented_address(const AddressSpace& space, std::string_view text) {
  const auto flat = [&](std::string_view s) -> std::optional<XmlAddress> {
    const auto v = segment_number(s);
    if (!v) return std::nullopt;
    const std::int64_t f = static_cast<std::int32_t>(*v);
    // SegmentedAddress(space, flat): the default segment, the offset in it.
    if (space.protected_mode) {
      const auto o = valid_offset(space, f);
      if (!o) return std::nullopt;
      return XmlAddress{&space, *o, program::default_segment(space, *o)};
    }
    const int segment = f > 0xFFFFF ? 0xFFFF : static_cast<int>((f >> 4) & 0xF000);
    const std::int64_t in = f > 0xFFFFF ? f - 0xFFFF0 : (f & 0xFFFF);
    const auto o = valid_offset(space, static_cast<std::int64_t>(segment) * 16 + in);
    if (!o) return std::nullopt;
    return XmlAddress{&space, *o, static_cast<std::uint32_t>(segment)};
  };
  const auto segmented = [&](std::string_view seg, std::string_view off) -> std::optional<XmlAddress> {
    const auto s = segment_number(seg);
    if (!s) return std::nullopt;
    const auto o = segment_number(off);
    if (!o) return std::nullopt;
    const auto segment = static_cast<std::int32_t>(*s);
    const auto offset = static_cast<std::int32_t>(*o);
    if (offset > 0xffff || segment > 0xffff) return std::nullopt;
    const auto v = valid_offset(space, static_cast<std::int64_t>(program::segmented_flat(space, static_cast<std::uint32_t>(segment), static_cast<std::uint64_t>(offset))));
    if (!v) return std::nullopt;
    return XmlAddress{&space, *v, static_cast<std::uint32_t>(segment)};
  };
  const std::size_t colon = text.find(':');
  if (colon == std::string_view::npos) return flat(text);
  const std::string_view head = text.substr(0, colon), rest = text.substr(colon + 1);
  if (head != space.name) return segmented(head, rest);
  if (const std::size_t second = rest.find(':'); second != std::string_view::npos) return segmented(rest.substr(0, second), rest.substr(second + 1));
  return flat(rest);
}

std::optional<XmlAddress> in_space(const AddressSpace& space, std::string_view text) {
  return space.segmented ? segmented_address(space, text) : generic_address(space, text);
}

/// String.replaceAll("::", ":"), left to right.
std::string collapse_colons(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    out += s[i];
    if (s[i] == ':' && i + 1 < s.size() && s[i + 1] == ':') ++i;
  }
  return out;
}

}  // namespace

std::string XmlAddress::str() const { return program::ghidra_address_string(address(), segment); }

std::string XmlAddress::item() const {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(offset));
  return space->name + ":" + buf;
}

std::optional<XmlAddress> Addresses::get(std::string_view text) const {
  if (text.starts_with("Stack[") && text.ends_with("]")) {
    // A stack address string, or nothing.
    const AddressSpace* stack = language_.stack_space();
    if (stack == nullptr) return std::nullopt;
    try {
      const auto o = valid_offset(*stack, numeric_parse(text.substr(6, text.size() - 7), true));
      if (o) return XmlAddress{stack, *o, std::nullopt};
    } catch (const JavaError&) {
    }
    return std::nullopt;
  }
  const AddressSpace& base = default_space();
  if (auto a = in_space(base, text)) return a;
  for (const auto& space : language_.spaces()) {
    if (space.get() == &base) continue;
    if (auto a = in_space(*space, text)) return a;
  }
  if (!overlays_.empty()) {
    // OverlayAddressSpace: "::" read as ":" first.
    const std::string collapsed = collapse_colons(text);
    for (const AddressSpace& overlay : overlays_) {
      if (auto a = generic_address(overlay, collapsed)) return a;
    }
  }
  return std::nullopt;
}

std::optional<XmlAddress> Addresses::parse(const std::string* text) const {
  if (text == nullptr) return std::nullopt;
  if (auto a = get(*text)) return a;
  if (const std::size_t i = text->find("::"); i != std::string::npos && i > 0) return get(std::string_view(*text).substr(i + 2));
  return std::nullopt;
}

const AddressSpace& Addresses::add_overlay(std::string name, const AddressSpace& base) {
  AddressSpace s = base;
  s.name = std::move(name);
  s.overlay_base = &base;
  s.overlay_id = static_cast<std::int64_t>(overlays_.size());
  s.show_name = true;
  s.segmented = false;
  return overlays_.emplace_back(std::move(s));
}

const AddressSpace* Addresses::find(std::string_view name) const {
  if (const AddressSpace* s = language_.find(name)) return s;
  for (const AddressSpace& overlay : overlays_) {
    if (overlay.name == name) return &overlay;
  }
  return nullptr;
}

std::expected<XmlAddress, std::string> add_no_wrap(const XmlAddress& a, std::int64_t n) {
  if (n == 0) return a;
  const Bounds b = bounds(*a.space);
  const auto hex = [](std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
    return std::string(buf);
  };
  const auto off = static_cast<std::int64_t>(a.offset);
  std::int64_t result = 0;
  bool over = false;
  if (n < 0) {
    if (n == INT64_MIN) return std::unexpected("Address Overflow in subtract: " + a.str() + " - 0x" + hex(static_cast<std::uint64_t>(n)));
    const std::int64_t d = -n;
    if (b.size != 0 && d > b.size) return std::unexpected("Address Overflow in subtract: " + a.str() + " - 0x" + hex(static_cast<std::uint64_t>(d)));
    result = static_cast<std::int64_t>(a.offset - static_cast<std::uint64_t>(d));
    over = b.is_signed ? result < b.min || result > off : static_cast<std::uint64_t>(off) < static_cast<std::uint64_t>(result);
    if (over) return std::unexpected("Address Overflow in subtract: " + a.str() + " - 0x" + hex(static_cast<std::uint64_t>(d)));
  } else {
    if (b.size != 0 && n > b.size) return std::unexpected("Address Overflow in add: " + a.str() + " + 0x" + hex(static_cast<std::uint64_t>(n)));
    result = static_cast<std::int64_t>(a.offset + static_cast<std::uint64_t>(n));
    if (b.is_signed) {
      over = result < off || result > b.max;
    } else {
      const std::uint64_t max = b.size == 0 ? UINT64_MAX : static_cast<std::uint64_t>(b.max);
      over = max < static_cast<std::uint64_t>(result) || static_cast<std::uint64_t>(result) < a.offset;
    }
    if (over) return std::unexpected("Address Overflow in add: " + a.str() + " 0x" + hex(static_cast<std::uint64_t>(n)));
  }
  return XmlAddress{a.space, static_cast<std::uint64_t>(result), std::nullopt};
}

}  // namespace geryon::loaders::xml
