#include "geryon/program/search.hh"

#include <algorithm>
#include <cstring>

#include "geryon/program/program.hh"

namespace geryon::program {

namespace {

int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::uint8_t fold(std::uint8_t b) { return b >= 'A' && b <= 'Z' ? static_cast<std::uint8_t>(b + 32) : b; }

/// UTF-8 to code points; invalid sequences are an error.
Result<std::u32string> decode_utf8(std::string_view s) {
  const auto bad = [] { return std::unexpected(Error{Errc::InvalidArgument, "the text isn't valid UTF-8"}); };
  std::u32string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    const int n = b < 0x80 ? 0 : (b & 0xe0) == 0xc0 ? 1 : (b & 0xf0) == 0xe0 ? 2 : (b & 0xf8) == 0xf0 ? 3 : -1;
    if (n < 0 || i + static_cast<std::size_t>(n) >= s.size()) return bad();
    char32_t cp = n == 0 ? b : b & (0x3f >> n);
    for (int k = 1; k <= n; ++k) {
      const auto c = static_cast<unsigned char>(s[i + static_cast<std::size_t>(k)]);
      if ((c & 0xc0) != 0x80) return bad();
      cp = (cp << 6) | (c & 0x3f);
    }
    out.push_back(cp);
    i += static_cast<std::size_t>(n) + 1;
  }
  return out;
}

}  // namespace

Result<BytePattern> BytePattern::hex(std::string_view text) {
  BytePattern p;
  std::string digits;
  for (char c : text) {
    if (c == ' ' || c == '\t' || c == ',') continue;
    digits += c;
  }
  if (digits.starts_with("0x") || digits.starts_with("0X")) digits.erase(0, 2);
  if (digits.empty() || digits.size() % 2 != 0) {
    return std::unexpected(Error{Errc::InvalidArgument, "hex bytes come in pairs of digits (\"?\" for any)"});
  }
  for (std::size_t i = 0; i < digits.size(); i += 2) {
    std::uint8_t v = 0, m = 0;
    for (int k = 0; k < 2; ++k) {
      const char c = digits[i + static_cast<std::size_t>(k)];
      const int shift = k == 0 ? 4 : 0;
      if (c == '?' || c == '.') continue;
      const int n = nibble(c);
      if (n < 0) return std::unexpected(Error{Errc::InvalidArgument, std::string("not a hex digit: ") + c});
      v = static_cast<std::uint8_t>(v | (n << shift));
      m = static_cast<std::uint8_t>(m | (0xf << shift));
    }
    p.value.push_back(v);
    p.mask.push_back(m);
  }
  return p;
}

Result<BytePattern> BytePattern::binary(std::string_view text) {
  BytePattern p;
  std::string bits;
  for (char c : text) {
    if (c == ' ' || c == '\t' || c == ',') continue;
    bits += c;
  }
  if (bits.empty() || bits.size() % 8 != 0) return std::unexpected(Error{Errc::InvalidArgument, "binary bytes come in eights of bits"});
  for (std::size_t i = 0; i < bits.size(); i += 8) {
    std::uint8_t v = 0, m = 0;
    for (int k = 0; k < 8; ++k) {
      const char c = bits[i + static_cast<std::size_t>(k)];
      const int bit = 7 - k;
      if (c == 'x' || c == 'X' || c == '.' || c == '?') continue;
      if (c != '0' && c != '1') return std::unexpected(Error{Errc::InvalidArgument, std::string("'") + c + "' isn't a bit"});
      if (c == '1') v = static_cast<std::uint8_t>(v | (1 << bit));
      m = static_cast<std::uint8_t>(m | (1 << bit));
    }
    p.value.push_back(v);
    p.mask.push_back(m);
  }
  return p;
}

Result<BytePattern> BytePattern::string(std::string_view utf8, Encoding encoding, bool case_sensitive) {
  if (utf8.empty()) return std::unexpected(Error{Errc::InvalidArgument, "nothing to look for"});
  BytePattern p;
  p.fold_ascii_case = !case_sensitive;
  if (encoding == Encoding::Utf8) {
    for (char c : utf8) p.value.push_back(static_cast<std::uint8_t>(c));
  } else {
    auto cps = decode_utf8(utf8);
    if (!cps) return std::unexpected(cps.error());
    std::u16string units;
    for (char32_t cp : *cps) {
      if (cp >= 0x10000) {
        units.push_back(static_cast<char16_t>(0xd800 + ((cp - 0x10000) >> 10)));
        units.push_back(static_cast<char16_t>(0xdc00 + ((cp - 0x10000) & 0x3ff)));
      } else {
        units.push_back(static_cast<char16_t>(cp));
      }
    }
    for (char16_t u : units) {
      const auto lo = static_cast<std::uint8_t>(u & 0xff), hi = static_cast<std::uint8_t>(u >> 8);
      if (encoding == Encoding::Utf16Le) {
        p.value.push_back(lo);
        p.value.push_back(hi);
      } else {
        p.value.push_back(hi);
        p.value.push_back(lo);
      }
    }
  }
  p.mask.assign(p.value.size(), 0xff);
  return p;
}

std::optional<std::size_t> BytePattern::find(std::span<const std::uint8_t> data, std::size_t from) const {
  const std::size_t n = value.size();
  if (n == 0 || data.size() < n) return std::nullopt;
  // Anchored on the first fully known byte: memchr finds candidates fast.
  std::size_t anchor = n;
  for (std::size_t i = 0; i < n; ++i) {
    if (mask[i] == 0xff && !(fold_ascii_case && fold(value[i]) != value[i]) &&
        !(fold_ascii_case && value[i] >= 'a' && value[i] <= 'z')) {
      anchor = i;
      break;
    }
  }
  const auto matches_at = [&](std::size_t at) {
    for (std::size_t i = 0; i < n; ++i) {
      std::uint8_t b = data[at + i] & mask[i];
      std::uint8_t v = value[i] & mask[i];
      if (fold_ascii_case && mask[i] == 0xff) {
        b = fold(b);
        v = fold(v);
      }
      if (b != v) return false;
    }
    return true;
  };
  for (std::size_t at = from; at + n <= data.size();) {
    if (anchor < n) {
      const void* hit = std::memchr(data.data() + at + anchor, value[anchor], data.size() - n + 1 - at);
      if (hit == nullptr) return std::nullopt;
      at = static_cast<std::size_t>(static_cast<const std::uint8_t*>(hit) - data.data()) - anchor;
    }
    if (matches_at(at)) return at;
    ++at;
  }
  return std::nullopt;
}

std::vector<MemoryMatch> search_memory(const Program& program, const ByteMatcher& matcher, const SearchScope& scope,
                                       std::size_t max, const std::atomic<bool>* cancel,
                                       const std::function<void(int)>& progress) {
  std::vector<MemoryMatch> out;
  // The parts of the initialized blocks in scope: (block, first offset, length).
  struct Part {
    const MemoryBlock* block;
    std::uint64_t offset, length;
  };
  std::vector<Part> parts;
  std::uint64_t total = 0;
  for (const MemoryBlock& b : program.blocks()) {
    if (!b.initialized() && !b.mapped()) continue;
    if (!scope.set) {
      parts.push_back({&b, 0, b.length});
      total += b.length;
      continue;
    }
    AddressSet whole;
    whole.add(b.start, b.end());
    for (const AddressSet::Range& r : scope.set->intersection(whole).ranges()) {
      const std::uint64_t length = r.last.offset - r.first.offset + 1;
      parts.push_back({&b, r.first.offset - b.start.offset, length});
      total += length;
    }
  }
  constexpr std::uint64_t kChunk = 4 << 20;
  std::uint64_t done = 0;
  std::vector<std::uint8_t> buf;
  for (const Part& part : parts) {
    for (std::uint64_t at = 0; at < part.length; at += kChunk) {
      if (cancel != nullptr && cancel->load()) return out;
      // This chunk and the overlap after it, so a match straddling the boundary is seen;
      // only matches starting inside the chunk count.
      const std::uint64_t len = std::min<std::uint64_t>(part.length - at, kChunk + kSearchOverlap);
      const std::uint64_t own = std::min<std::uint64_t>(part.length - at, kChunk);
      buf.resize(static_cast<std::size_t>(len));
      if (!program.read_block(*part.block, part.offset + at, std::as_writable_bytes(std::span(buf)))) continue;
      for (std::size_t from = 0;;) {
        auto m = matcher(buf, from);
        if (!m || m->first >= own) break;
        out.push_back({Address{part.block->start.space, part.block->start.offset + part.offset + at + m->first}, m->second});
        if (out.size() >= max) return out;
        from = m->first + 1;
      }
      done += own;
      if (progress && total > 0) progress(static_cast<int>(100 * done / total));
    }
  }
  return out;
}

}  // namespace geryon::program
