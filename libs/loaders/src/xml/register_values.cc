// RegisterValuesXmlMgr: REGISTER_VALUES' ranges, each value set as ProgramContext.setValue
// sets a BigInteger: shifted into its base register and masked as RegisterValue does.

#include <set>

#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

/// A BigInteger: its sign and its magnitude, big-endian.
struct Big {
  bool negative = false;
  std::vector<std::uint8_t> magnitude;
};

[[noreturn]] void nfe(std::string message) { throw JavaError("java.lang.NumberFormatException", std::move(message)); }

int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/// new BigInteger(s, 16): one sign at the front, leading zeros skipped, the digits read in groups
/// of seven by Integer.parseInt, whose NumberFormatException names the group.
Big big_integer(const std::string& s) {
  Big out;
  std::size_t cursor = 0;
  const std::size_t minus = s.rfind('-'), plus = s.rfind('+');
  if (minus != std::string::npos) {
    if (minus != 0 || plus != std::string::npos) nfe("Illegal embedded sign character");
    out.negative = true;
    cursor = 1;
  } else if (plus != std::string::npos) {
    if (plus != 0) nfe("Illegal embedded sign character");
    cursor = 1;
  }
  if (cursor == s.size()) nfe("Zero length BigInteger");
  while (cursor < s.size() && hex_digit(s[cursor]) == 0) ++cursor;
  if (cursor == s.size()) {
    out.negative = false;
    return out;
  }
  const std::size_t digits = s.size() - cursor;
  std::size_t group = digits % 7 == 0 ? 7 : digits % 7;
  std::vector<int> nibbles;
  while (cursor < s.size()) {
    const std::string part = s.substr(cursor, group);
    for (const char c : part) {
      if (hex_digit(c) < 0) nfe("For input string: \"" + part + "\" under radix 16");
      nibbles.push_back(hex_digit(c));
    }
    cursor += group;
    group = 7;
  }
  if (nibbles.size() % 2 != 0) nibbles.insert(nibbles.begin(), 0);
  for (std::size_t i = 0; i < nibbles.size(); i += 2) out.magnitude.push_back(static_cast<std::uint8_t>(nibbles[i] * 16 + nibbles[i + 1]));
  return out;
}

/// value.shiftLeft(bits).toByteArray(): two's complement, big-endian, as few bytes as hold the sign.
std::vector<std::uint8_t> shifted_bytes(const Big& value, int bits) {
  std::vector<std::uint8_t> m = value.magnitude;
  if (m.empty()) return {0};
  m.insert(m.begin(), 0);  // room for the sign
  for (int i = 0; i < bits / 8; ++i) m.push_back(0);
  if (const int r = bits % 8; r != 0) {
    std::uint8_t carry = 0;
    for (auto it = m.rbegin(); it != m.rend(); ++it) {
      const auto next = static_cast<std::uint8_t>(*it >> (8 - r));
      *it = static_cast<std::uint8_t>((*it << r) | carry);
      carry = next;
    }
    m.insert(m.begin(), carry);
  }
  if (value.negative) {
    bool borrow = true;
    for (auto it = m.rbegin(); it != m.rend(); ++it) {
      *it = static_cast<std::uint8_t>(~*it);
      if (borrow) {
        *it = static_cast<std::uint8_t>(*it + 1);
        borrow = *it == 0;
      }
    }
  }
  const std::uint8_t pad = value.negative ? 0xFF : 0x00;
  std::size_t first = 0;
  while (first + 1 < m.size() && m[first] == pad && ((m[first + 1] & 0x80) != 0) == value.negative) ++first;
  return {m.begin() + static_cast<std::ptrdiff_t>(first), m.end()};
}

/// new RegisterValue(reg, value): the base register's mask for it, then the shifted value's low
/// bytes under it, the sign carried into what it hasn't.
std::vector<std::uint8_t> register_bytes(const program::Register& reg, const program::Register& base, const Big& value) {
  const auto size = static_cast<std::size_t>(base.num_bytes);
  std::vector<std::uint8_t> mask(size, 0);
  for (int i = 0; i < reg.bit_length; ++i) {
    const int bit = reg.lsb_in_base + i;
    const std::size_t byte = size - 1 - static_cast<std::size_t>(bit / 8);
    if (byte < size) mask[byte] |= static_cast<std::uint8_t>(1U << (bit % 8));
  }
  const std::vector<std::uint8_t> v = shifted_bytes(value, reg.lsb_in_base);
  const auto diff = static_cast<std::ptrdiff_t>(size) - static_cast<std::ptrdiff_t>(v.size());
  const std::uint8_t sign = value.negative ? 0xFF : 0x00;
  std::vector<std::uint8_t> out(size * 2);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = mask[i];
    const std::ptrdiff_t at = static_cast<std::ptrdiff_t>(i) - diff;
    out[size + i] = at >= 0 ? static_cast<std::uint8_t>(v[static_cast<std::size_t>(at)] & mask[i]) : sign;
  }
  return out;
}

void read_range(Context& ctx, const Event& e, std::set<std::string>& undefined) {
  const std::string* name = e.attribute("REGISTER");
  if (name == nullptr) throw JavaError("ghidra.util.xml.XmlAttributeException", "REGISTER attribute missing for REGISTER_VALUE_RANGE element");
  const std::string* value_text = e.attribute("VALUE");
  if (value_text == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.startsWith(String)\" because \"valueStr\" is null");
  std::string v = *value_text;
  if (v.starts_with("0x") || v.starts_with("0X")) v = v.substr(2);
  const Big value = big_integer(v);
  const std::string* start_text = e.attribute("START_ADDRESS");
  if (start_text == nullptr) throw JavaError("ghidra.util.xml.XmlAttributeException", "START_ADDRESS attribute missing for REGISTER_VALUE_RANGE element");
  const auto start = ctx.addresses.parse(start_text);
  if (!start) throw JavaError("ghidra.program.model.address.AddressFormatException", "Incompatible Register Address: " + *start_text);
  const std::int64_t length = parse_long(e.attribute("LENGTH"));
  if (length < 1) throw JavaError("ghidra.util.xml.XmlAttributeException", "LENGTH [" + std::to_string(length) + "] is illegal for REGISTER_VALUE_RANGE element");
  const program::Register* reg = ctx.language.registers().find(*name);
  if (reg == nullptr) {
    if (undefined.insert(*name).second) {
      ctx.log.append("REGISTER [" + *name + "] is not defined by " + ctx.language.id() + ", register values will be ignored");
    }
    return;
  }
  const auto end = add_no_wrap(*start, length - 1);
  if (!end) throw JavaError("ghidra.program.model.address.AddressOverflowException", end.error());
  const std::vector<std::uint8_t> bytes = register_bytes(*reg, ctx.language.registers().base(*reg), value);
  ctx.apply("register_value", {{"address", Value::text(start->item())}, {"end", Value::text(end->item())}, {"register", Value::text(reg->name)},
                               {"bits", Value::bytes(bytes)}});
}

[[noreturn]] void sax(std::string message) { throw JavaError("org.xml.sax.SAXParseException", std::move(message)); }

}  // namespace

void read_register_values(Context& ctx) {
  PullParser& parser = *ctx.parser;
  std::set<std::string> undefined;
  const Event* e = parser.next();
  if (e == nullptr || !e->start || e->name != "REGISTER_VALUES") sax("Expected REGISTER_VALUES start tag");
  e = parser.next();
  while (e != nullptr && e->start && e->name == "REGISTER_VALUE_RANGE") {
    try {
      read_range(ctx, *e, undefined);
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
    }
    e = parser.next();
    if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.isStart()\" because \"element\" is null");
    if (e->start || !equals_ignore_case(e->name, "REGISTER_VALUE_RANGE")) sax("Expected REGISTER_VALUE_RANGE end tag");
    e = parser.next();
  }
  if (e != nullptr && e->name != "REGISTER_VALUES") sax("Expected REGISTER_VALUES end tag");
}

}  // namespace geryon::loaders::xml
