#include "geryon/asm/java.hh"

#include <algorithm>
#include <numeric>

namespace geryon::assembler {

std::int32_t java_hash(std::u16string_view s) {
  std::int32_t h = 0;
  for (const char16_t c : s) h = jfold(h, static_cast<std::int32_t>(c));
  return h;
}

std::int32_t java_hash(std::string_view s) {
  // ASCII needs no decoding.
  if (std::ranges::all_of(s, [](char c) { return (static_cast<unsigned char>(c) & 0x80) == 0; })) {
    std::int32_t h = 0;
    for (const char c : s) h = jfold(h, static_cast<std::int32_t>(c));
    return h;
  }
  return java_hash(std::u16string_view(utf16(s)));
}

std::u16string utf16(std::string_view in) {
  std::u16string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size();) {
    const auto b = static_cast<unsigned char>(in[i]);
    char32_t cp = 0;
    int extra = 0;
    if (b < 0x80) {
      cp = b;
    } else if ((b & 0xe0) == 0xc0 && b >= 0xc2) {
      cp = b & 0x1f;
      extra = 1;
    } else if ((b & 0xf0) == 0xe0) {
      cp = b & 0x0f;
      extra = 2;
    } else if ((b & 0xf8) == 0xf0 && b <= 0xf4) {
      cp = b & 0x07;
      extra = 3;
    } else {
      out.push_back(u'�');
      ++i;
      continue;
    }
    bool ok = true;
    for (int k = 1; ok && k <= extra; ++k) {
      if (i + static_cast<std::size_t>(k) >= in.size()) {
        ok = false;
        break;
      }
      const auto c = static_cast<unsigned char>(in[i + static_cast<std::size_t>(k)]);
      if ((c & 0xc0) != 0x80) {
        ok = false;
        break;
      }
      cp = (cp << 6) | (c & 0x3f);
    }
    if (!ok || (extra == 2 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) || (extra == 3 && (cp < 0x10000 || cp > 0x10ffff))) {
      out.push_back(u'�');
      ++i;
      continue;
    }
    if (cp >= 0x10000) {
      cp -= 0x10000;
      out.push_back(static_cast<char16_t>(0xd800 + (cp >> 10)));
      out.push_back(static_cast<char16_t>(0xdc00 + (cp & 0x3ff)));
    } else {
      out.push_back(static_cast<char16_t>(cp));
    }
    i += static_cast<std::size_t>(extra) + 1;
  }
  return out;
}

std::string utf8(std::u16string_view in) {
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    char32_t cp = in[i];
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < in.size() && in[i + 1] >= 0xdc00 && in[i + 1] <= 0xdfff) {
      cp = 0x10000 + ((cp - 0xd800) << 10) + (in[i + 1] - 0xdc00);
      ++i;
    } else if (cp >= 0xd800 && cp <= 0xdfff) {
      cp = 0xfffd;
    }
    if (cp < 0x80) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else {
      out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
  }
  return out;
}

int java_compare(std::u16string_view a, std::u16string_view b) {
  const std::size_t n = std::min(a.size(), b.size());
  for (std::size_t i = 0; i < n; ++i) {
    if (a[i] != b[i]) return static_cast<int>(a[i]) - static_cast<int>(b[i]);
  }
  return static_cast<int>(a.size()) - static_cast<int>(b.size());
}

int java_compare(std::string_view a, std::string_view b) {
  const bool ascii = std::ranges::all_of(a, [](char c) { return (static_cast<unsigned char>(c) & 0x80) == 0; }) &&
                     std::ranges::all_of(b, [](char c) { return (static_cast<unsigned char>(c) & 0x80) == 0; });
  if (!ascii) return java_compare(std::u16string_view(utf16(a)), std::u16string_view(utf16(b)));
  const std::size_t n = std::min(a.size(), b.size());
  for (std::size_t i = 0; i < n; ++i) {
    if (a[i] != b[i]) return static_cast<int>(static_cast<unsigned char>(a[i])) - static_cast<int>(static_cast<unsigned char>(b[i]));
  }
  return static_cast<int>(a.size()) - static_cast<int>(b.size());
}

namespace {

/// HashMap.tableSizeFor.
int table_size_for(int cap) {
  int n = -1;
  if (cap > 1) n = static_cast<int>(std::bit_ceil(static_cast<unsigned>(cap))) - 1;
  return n < 0 ? 1 : (n >= (1 << 30) ? (1 << 30) : n + 1);
}

std::int32_t spread(std::int32_t h) { return h ^ jishr(h, 16); }

}  // namespace

int java_capacity_for(std::size_t n) {
  const auto wanted = static_cast<int>(static_cast<float>(n) / 0.75F) + 1;
  return table_size_for(std::max(wanted, 16));
}

std::vector<std::size_t> java_hash_order(const std::vector<std::int32_t>& hashes, int initial_capacity) {
  int cap = table_size_for(std::max(initial_capacity, 1));
  std::vector<int> counts(static_cast<std::size_t>(cap));
  std::vector<std::int32_t> spread_hashes;
  spread_hashes.reserve(hashes.size());
  const auto rehash = [&] {
    counts.assign(static_cast<std::size_t>(cap), 0);
    for (const std::int32_t h : spread_hashes) ++counts[static_cast<std::size_t>(h & (cap - 1))];
  };
  std::size_t size = 0;
  for (const std::int32_t raw : hashes) {
    const std::int32_t h = spread(raw);
    spread_hashes.push_back(h);
    const auto bucket = static_cast<std::size_t>(h & (cap - 1));
    const int before = counts[bucket]++;
    if (before >= 8) {
      // treeifyBin: a small table grows instead; a large one makes a tree bin.
      if (cap < 64) {
        cap *= 2;
        rehash();
      } else {
        throw JavaError("TreeBin", "a hashed collection's bucket became a tree bin, whose order isn't modeled");
      }
    }
    if (++size > static_cast<std::size_t>(static_cast<double>(cap) * 0.75)) {
      cap *= 2;
      rehash();
    }
  }
  std::vector<std::size_t> order(hashes.size());
  std::iota(order.begin(), order.end(), std::size_t{0});
  std::ranges::stable_sort(order, {}, [&](std::size_t i) { return spread_hashes[i] & (cap - 1); });
  return order;
}

}  // namespace geryon::assembler
