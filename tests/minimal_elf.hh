#pragma once

// A small x86-64 ELF for fuzzers that need a program to import into or analyze over (the DWARF
// and GCC exception fuzzers'), built here rather than kept as a binary.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace geryon::test {

/// An ELF64 executable for x86-64 (gcc, SysV) of a .text segment of `text_size` RET bytes at
/// `text`, and, where `data_size` isn't 0, a writable .data segment of zeros at `data`. Both
/// addresses are page aligned, the data's after the text's.
inline std::vector<std::byte> minimal_elf_x86_64(std::uint64_t text, std::uint64_t text_size, std::uint64_t data = 0, std::uint64_t data_size = 0) {
  constexpr std::size_t kPage = 0x1000;
  const std::size_t text_at = kPage;
  const std::size_t data_at = text_at + (text_size + kPage - 1) / kPage * kPage;
  std::vector<std::uint8_t> f(data_at + data_size, 0);
  const auto put = [&](std::size_t at, std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) f[at + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v >> (8 * i));
  };
  const int segments = data_size != 0 ? 2 : 1;
  const int sections = data_size != 0 ? 4 : 3;  // null, .text, [.data,] .shstrtab
  // The ELF header.
  const std::uint8_t ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1, 0};
  std::memcpy(f.data(), ident, sizeof ident);
  put(0x10, 2, 2), put(0x12, 0x3e, 2), put(0x14, 1, 4), put(0x18, text, 8), put(0x20, 0x40, 8), put(0x28, 0x200, 8);
  put(0x34, 64, 2), put(0x36, 56, 2), put(0x38, static_cast<std::uint64_t>(segments), 2), put(0x3a, 64, 2);
  put(0x3c, static_cast<std::uint64_t>(sections), 2), put(0x3e, static_cast<std::uint64_t>(sections - 1), 2);
  // The program headers: PT_LOAD R+X, then PT_LOAD R+W.
  const auto segment = [&](std::size_t at, std::uint64_t flags, std::uint64_t offset, std::uint64_t address, std::uint64_t size) {
    put(at, 1, 4), put(at + 4, flags, 4), put(at + 8, offset, 8), put(at + 16, address, 8), put(at + 24, address, 8);
    put(at + 32, size, 8), put(at + 40, size, 8), put(at + 48, kPage, 8);
  };
  segment(0x40, 5, text_at, text, text_size);
  if (data_size != 0) segment(0x78, 6, data_at, data, data_size);
  // The section names, then the section headers.
  const char names[] = "\0.text\0.data\0.shstrtab";
  std::memcpy(f.data() + 0x100, names, sizeof names);
  const auto section = [&](int n, std::uint64_t name, std::uint64_t type, std::uint64_t flags, std::uint64_t address, std::uint64_t offset, std::uint64_t size) {
    const std::size_t at = 0x200 + 64 * static_cast<std::size_t>(n);
    put(at, name, 4), put(at + 4, type, 4), put(at + 8, flags, 8), put(at + 16, address, 8), put(at + 24, offset, 8), put(at + 32, size, 8);
    put(at + 48, 1, 8);
  };
  section(1, 1, 1, 6, text, text_at, text_size);  // SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
  if (data_size != 0) section(2, 7, 1, 3, data, data_at, data_size);  // SHF_WRITE | SHF_ALLOC
  section(sections - 1, 13, 3, 0, 0, 0x100, sizeof names);  // SHT_STRTAB
  std::memset(f.data() + text_at, 0xc3, text_size);
  std::vector<std::byte> out(f.size());
  std::memcpy(out.data(), f.data(), f.size());
  return out;
}

}  // namespace geryon::test
