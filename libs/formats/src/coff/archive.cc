#include "geryon/formats/coff/archive.hh"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <string_view>

namespace geryon::formats::coff {

namespace {

constexpr std::string_view kMagic = "!<arch>\n";
constexpr std::uint64_t kHeaderSize = 60;  // CAMH_PAYLOAD_OFF, CAMH_MIN_SIZE

std::string hex(std::uint64_t v) {
  char buf[17];
  const auto [end, ec] = std::to_chars(buf, buf + sizeof buf, v, 16);
  return std::string(buf, end);
}

/// String.trim: what's at most a space, off both ends.
std::string trimmed(std::string s) {
  const auto keep = [](char c) { return static_cast<unsigned char>(c) > 0x20; };
  s.erase(s.begin(), std::find_if(s.begin(), s.end(), keep));
  s.erase(std::find_if(s.rbegin(), s.rend(), keep).base(), s.end());
  return s;
}

/// Long.parseLong (and Integer.parseInt, within `limit`): an optional sign and decimal digits.
std::optional<std::int64_t> parse_long(std::string_view s, std::int64_t limit = INT64_MAX) {
  std::string_view digits = s;
  bool negative = false;
  if (!digits.empty() && (digits.front() == '-' || digits.front() == '+')) {
    negative = digits.front() == '-';
    digits.remove_prefix(1);
  }
  if (digits.empty() || !std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; })) return std::nullopt;
  std::uint64_t v = 0;
  const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), v);
  if (ec != std::errc() || end != digits.data() + digits.size()) return std::nullopt;
  const auto max = static_cast<std::uint64_t>(limit);
  if (negative ? v > max + 1 : v > max) return std::nullopt;
  return negative ? static_cast<std::int64_t>(0 - v) : static_cast<std::int64_t>(v);
}

/// LongNamesMember.readTerminatedString: bytes up to a NUL or newline, or the end, each a char
/// as Java's (char) of a byte makes it.
std::string terminated_string(const BinaryReader& reader, std::uint64_t index) {
  std::string out;
  for (; index < reader.length(); ++index) {
    const std::uint8_t b = reader.u8(index);
    if (b == 0 || b == '\n') break;
    if (b < 0x80) {
      out.push_back(static_cast<char>(b));
    } else {  // U+FF80..U+FFFF, in UTF-8
      const unsigned c = 0xff00U | b;
      out.push_back(static_cast<char>(0xe0 | (c >> 12)));
      out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    }
  }
  return out;
}

/// An int count times an element size, as Java's int arithmetic wraps it.
std::int64_t int_times(std::int32_t count, std::uint32_t size) {
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(count) * size);
}

/// CoffArchiveMemberHeader.read.
ArchiveMember read_member(BinaryReader& reader, const std::optional<std::uint64_t>& long_names, const std::function<void(const std::string&)>& warn) {
  if (reader.index() % 2 != 0) reader.skip(1);
  const std::uint64_t at = reader.index();
  ArchiveMember m;
  m.header_offset = at;
  m.name = trimmed(reader.fixed_ascii_string(at, 16));
  const std::string date = trimmed(reader.fixed_ascii_string(at + 16, 12));
  m.user_id = trimmed(reader.fixed_ascii_string(at + 28, 6));
  m.group_id = trimmed(reader.fixed_ascii_string(at + 34, 6));
  m.mode = trimmed(reader.fixed_ascii_string(at + 40, 8));
  const std::string size = trimmed(reader.fixed_ascii_string(at + 48, 10));
  const std::string end_of_header = reader.fixed_ascii_string(at + 58, 2);
  if (end_of_header != "`\n") throw IoError("Bad EOH magic string: " + end_of_header);
  std::uint64_t payload = at + kHeaderSize;
  const auto parsed = parse_long(size);
  if (!parsed) throw IoError("Bad size value: " + size);
  if (*parsed < 0) throw IoError("Invalid CoffArchiveMember size string: " + size);
  m.size = static_cast<std::uint64_t>(*parsed);
  if (m.name.starts_with("#1/")) {
    // BSD's: the name leads the payload, padded with NULs.
    const auto length = parse_long(std::string_view(m.name).substr(3), INT32_MAX);
    if (!length) throw IoError("Bad name len value: " + m.name);
    if (*length > *parsed) throw IoError("Bad CoffArchiveMember #1 name length: " + m.name);
    if (*length < 0) throw IoError("Bad name len value: " + m.name);
    m.name = reader.fixed_ascii_string(payload, static_cast<std::uint64_t>(*length));
    m.size -= static_cast<std::uint64_t>(*length);
    payload += static_cast<std::uint64_t>(*length);
  } else if (m.name.size() > 1 && m.name.front() == '/' && std::all_of(m.name.begin() + 1, m.name.end(), [](char c) { return c >= '0' && c <= '9'; }) &&
             long_names) {
    const auto offset = parse_long(std::string_view(m.name).substr(1));
    if (!offset) throw IoError("Bad long name offset: " + m.name);
    m.name = terminated_string(BinaryReader(reader.provider(), false), *long_names + static_cast<std::uint64_t>(*offset));
    if (m.name.ends_with('/')) m.name.pop_back();
  } else if (m.name.starts_with('/')) {
    // "/" and "//" stay as they are.
  } else if (m.name.ends_with('/')) {
    m.name.pop_back();
  }
  if (!date.empty()) {
    if (const auto seconds = parse_long(date)) {
      m.date = static_cast<std::int64_t>(static_cast<std::uint64_t>(*seconds) * 1000U);
    } else if (warn) {
      warn("COFF Archive: bad date value: [" + date + "] in " + reader.provider().name() + " for [" + m.name + "] at file offset 0x" + hex(at));
    }
  }
  m.payload_offset = payload;
  reader.set_index(payload);
  return m;
}

/// readNextAsciiString's length with its NUL: how far it moved the reader.
int next_string_length(BinaryReader& reader) {
  const std::uint64_t before = reader.index();
  (void)reader.next_ascii_string();
  return static_cast<int>(reader.index() - before);
}

/// FirstLinkerMember, skipped: its symbol count, offsets and names, big-endian.
LinkerMember skip_first_linker(BinaryReader& reader, const ArchiveMember& m) {
  const std::uint64_t at = reader.index();
  LinkerMember out;
  out.offset = at;
  BinaryReader big = reader.clone(at);
  big.set_little_endian(false);
  const std::int32_t symbols = big.next_s32();
  out.symbols = symbols;
  big.set_index(big.index() + static_cast<std::uint64_t>(int_times(symbols, 4)));
  for (std::int32_t i = 0; i < symbols; ++i) out.string_lengths.push_back(next_string_length(big));
  reader.set_index(at + m.size);
  return out;
}

/// SecondLinkerMember, skipped: whichever byte order its member count reads small in.
LinkerMember skip_second_linker(BinaryReader& reader, const ArchiveMember& m) {
  const std::uint64_t at = reader.index();
  LinkerMember out;
  out.offset = at;
  const bool little = reader.little_endian();
  const auto peeked = static_cast<std::uint32_t>(reader.s32(at));
  if ((peeked & 0xff000000U) != 0 && (peeked & 0xffU) != 0) {
    throw IoError("Invalid COFF: unable to determine big-endian or little-endian; too many members detected.");
  }
  if ((peeked & 0xff000000U) != 0) reader.set_little_endian(!little);
  const std::int32_t members = reader.next_s32();
  out.members = members;
  reader.set_index(reader.index() + static_cast<std::uint64_t>(int_times(members, 4)));
  const std::int32_t symbols = reader.next_s32();
  out.symbols = symbols;
  reader.set_index(reader.index() + static_cast<std::uint64_t>(int_times(symbols, 2)));
  for (std::int32_t i = 0; i < symbols; ++i) out.string_lengths.push_back(next_string_length(reader));
  reader.set_index(at + m.size);
  reader.set_little_endian(little);
  return out;
}

/// LongNamesMember: each string's length with its terminator (a NUL or a newline; the file's end
/// is none), from the member's start up to its end.
std::vector<int> long_name_lengths(const BinaryReader& reader, std::uint64_t at, std::uint64_t size) {
  std::vector<int> out;
  const std::uint64_t end = at + size;
  for (std::uint64_t index = at; index < end;) {
    std::uint64_t i = index;
    while (i < reader.length()) {
      const std::uint8_t b = reader.u8(i);
      if (b == 0 || b == '\n') break;
      ++i;
    }
    const auto length = static_cast<int>(i - index) + 1;  // a char per byte
    out.push_back(length);
    index += static_cast<std::uint64_t>(length);
  }
  return out;
}

}  // namespace

bool is_archive(const ByteProvider& provider) {
  if (provider.length() < kMagic.size()) return false;
  const auto bytes = provider.read(0, kMagic.size());
  return std::memcmp(bytes.data(), kMagic.data(), kMagic.size()) == 0;
}

std::optional<ArchiveHeader> read_archive(const ByteProvider& provider, const std::function<void(const std::string&)>& warn) {
  if (!is_archive(provider)) return std::nullopt;
  BinaryReader reader(provider, false);
  reader.set_index(kMagic.size());
  ArchiveHeader h;
  int number = 0;
  while (reader.index() + kHeaderSize <= provider.length()) {
    try {
      ArchiveMember m = read_member(reader, h.long_names, warn);
      if (m.name == "/") {
        switch (number) {
          case 0:
            h.first_linker_member = skip_first_linker(reader, m);
            h.first_linker = true;
            break;
          case 1:
            h.second_linker_member = skip_second_linker(reader, m);
            h.second_linker = true;
            break;
          default: throw ArchiveError("Invalid COFF: multiple 1st and 2nd linker members detected.");
        }
      } else if (m.name == "//") {
        if (h.long_names) throw ArchiveError("Invalid COFF: multiple long name members detected.");
        h.long_names = reader.index();
        h.long_name_lengths = long_name_lengths(reader, reader.index(), m.size);
        reader.set_index(reader.index() + m.size);
      }
      reader.set_index(m.payload_offset + m.size);
      h.members.push_back(std::move(m));
      ++number;
    } catch (const IoError& e) {
      // Partial success once there have been some good members.
      if (number <= 3) throw;
      if (warn) warn("Problem reading COFF archive headers in " + provider.name() + ", only " + std::to_string(number) + " members found.");
      break;
    }
  }
  h.is_ms = h.first_linker && h.second_linker && h.long_names;
  return h;
}

}  // namespace geryon::formats::coff
