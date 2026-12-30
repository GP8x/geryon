#pragma once

// A small PE for tests and fuzzers that need one to load into, built here rather than kept
// as a binary.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace geryon::test {

/// A PE32 DLL of one section whose export directory has three functions from ordinal 1, the
/// first two named, so the PE loader labels them and gives them Ordinal_1 and Ordinal_2; the
/// third has no label, as Java's createLabel refuses its empty name before its Ordinal_3.
inline std::vector<std::byte> minimal_pe_dll() {
  std::vector<std::uint8_t> f(0x400, 0);
  const auto put = [&](std::size_t at, std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) f[at + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v >> (8 * i));
  };
  const auto text = [&](std::size_t at, const char* s) { std::memcpy(f.data() + at, s, std::strlen(s) + 1); };
  put(0, 0x5A4D, 2);    // MZ
  put(0x3C, 0x40, 4);   // e_lfanew
  put(0x40, 0x4550, 4); // PE
  put(0x44, 0x14C, 2), put(0x46, 1, 2), put(0x54, 0xE0, 2), put(0x56, 0x2102, 2);
  const std::size_t o = 0x58;  // the optional header
  put(o, 0x10B, 2), put(o + 4, 0x200, 4), put(o + 16, 0x1000, 4), put(o + 20, 0x1000, 4);
  put(o + 28, 0x10000000, 4), put(o + 32, 0x1000, 4), put(o + 36, 0x200, 4), put(o + 40, 4, 2), put(o + 48, 4, 2);
  put(o + 56, 0x2000, 4), put(o + 60, 0x200, 4), put(o + 68, 3, 2);
  put(o + 72, 0x100000, 4), put(o + 76, 0x1000, 4), put(o + 80, 0x100000, 4), put(o + 84, 0x1000, 4), put(o + 92, 16, 4);
  put(o + 96, 0x1100, 4), put(o + 100, 0x100, 4);  // the export directory
  const std::size_t s = o + 0xE0;  // the section header
  text(s, ".text");
  put(s + 8, 0x200, 4), put(s + 12, 0x1000, 4), put(s + 16, 0x200, 4), put(s + 20, 0x200, 4), put(s + 36, 0x60000020, 4);
  // The code: three RETs, a function each.
  f[0x200] = f[0x204] = f[0x208] = 0xC3;
  // IMAGE_EXPORT_DIRECTORY at 0x1100 (file 0x300): name, base 1, 3 functions, 2 names.
  const std::size_t e = 0x300;
  put(e + 12, 0x1180, 4), put(e + 16, 1, 4), put(e + 20, 3, 4), put(e + 24, 2, 4);
  put(e + 28, 0x1140, 4), put(e + 32, 0x1150, 4), put(e + 36, 0x1160, 4);
  put(0x340, 0x1000, 4), put(0x344, 0x1004, 4), put(0x348, 0x1008, 4);  // AddressOfFunctions
  put(0x350, 0x1190, 4), put(0x354, 0x11A0, 4);                         // AddressOfNames
  put(0x360, 0, 2), put(0x362, 1, 2);                                   // AddressOfNameOrdinals
  text(0x380, "base.dll"), text(0x390, "alpha"), text(0x3A0, "beta");
  std::vector<std::byte> out(f.size());
  std::memcpy(out.data(), f.data(), f.size());
  return out;
}

}  // namespace geryon::test
