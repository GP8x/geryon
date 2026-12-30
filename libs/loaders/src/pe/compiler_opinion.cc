#include "pe/compiler_opinion.hh"

#include <algorithm>

#include "../golang.hh"
#include "geryon/loaders/bytes.hh"

namespace geryon::loaders::pe {

namespace {

/// CompilerOpinion.isGolang: a Go build id where .text's raw data starts (the one read its input
/// stream gives), or Go build info in the first 512 bytes of .data's.
bool is_golang(const NtHeader& nt, const ByteProvider& p) {
  const std::span<const std::byte> file = p.bytes();
  if (const SectionHeader* text = nt.section_named(".text"); text != nullptr && text->pointer_to_raw_data >= 0) {
    const auto at = static_cast<std::size_t>(text->pointer_to_raw_data);
    if (at < file.size() && file.size() - at >= golang::kBuildIdLength && golang::read_build_id(file.subspan(at, golang::kBuildIdLength))) return true;
  }
  if (const SectionHeader* data = nt.section_named(".data"); data != nullptr && data->pointer_to_raw_data >= 0 && data->size_of_raw_data > 0) {
    // ByteProviderWrapper(pointerToRawData, sizeOfRawData): a read past the file fails the search.
    const auto at = static_cast<std::size_t>(data->pointer_to_raw_data);
    if (at < file.size()) {
      const std::size_t length = std::min<std::size_t>(file.size() - at, static_cast<std::size_t>(data->size_of_raw_data));
      if (golang::find_build_info(file.subspan(at, length), 512) != -1) return true;
    }
  }
  return false;
}

}  // namespace

Compiler compiler_opinion(const PortableExecutable& pe) {
  const Compiler visual_studio{"visualstudio:unknown", "visualstudio"}, gcc{"gcc:unknown", "gcc"}, clang{"clang:unknown", "clang"},
      borland_pascal{"borland:pascal", "borlanddelphi"}, borland_cpp{"borland:c++", "borlandcpp"}, borland_unknown{"borland:unknown", "borlandcpp"},
      cli{"cli", "cli"}, golang{"golang", "golang"}, unknown{"unknown", "unknown"};
  enum class Choice { Unknown, GccVs, GccVsClang, Clang, BorlandPascal, BorlandCpp, BorlandUnk };
  const NtHeader& nt = *pe.nt();
  const ByteProvider& p = pe.provider();
  BinaryReader br(p, true);
  // isCLI: the COM descriptor's IL-only flag, with no managed native header.
  if (nt.optional.directories.size() > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
    const DataDirectoryEntry& d = nt.optional.directories[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
    if (d.virtual_address != 0 && d.virtual_address >= 0 && d.virtual_address < nt.optional.size_of_image && d.size >= 0) {
      const std::int64_t ptr = static_cast<std::int32_t>(nt.rva_to_pointer(d.virtual_address));
      if (ptr >= 0) {
        const std::int32_t flags = br.s32(static_cast<std::uint64_t>(ptr + 16));
        const std::int32_t native = br.s32(static_cast<std::uint64_t>(ptr + 64));
        if ((flags & 1) == 1 && native == 0) return cli;
      }
    }
  }
  Choice offset_choice = Choice::Unknown, asm_choice = Choice::Unknown, err_choice = Choice::Unknown;
  const std::int32_t lfanew = pe.dos().e_lfanew;
  if (lfanew == 0x80) {
    offset_choice = Choice::GccVs;
  } else if (lfanew == 0x78) {
    offset_choice = Choice::Clang;
  } else if (lfanew >= 0x80) {
    const std::int32_t a = br.s32(0x80), b = br.s32(0x84);
    if (a != 0 && b != 0 && (a ^ b) == 0x536e6144) return visual_studio;  // "DanS"
    if (lfanew == 0x100) {
      offset_choice = Choice::BorlandPascal;
    } else if (lfanew == 0x200) {
      offset_choice = Choice::BorlandCpp;
    } else if (lfanew > 0x300) {
      return unknown;
    }
  }
  if (0x40 + 256 > static_cast<std::int64_t>(p.length())) return unknown;
  const std::vector<std::byte> stub = br.bytes(0x40, 256);
  const auto starts_with = [&](std::initializer_list<int> want) {
    std::size_t i = 0;
    for (const int w : want) {
      if (stub[i++] != static_cast<std::byte>(w)) return false;
    }
    return true;
  };
  if (starts_with({0xBA, 0x10, 0x00, 0x0E, 0x1F, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, 0x90, 0x90})) {
    asm_choice = Choice::BorlandUnk;
  } else if (starts_with({0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21})) {
    asm_choice = Choice::GccVsClang;
  }
  std::string text(256, '\0');
  std::transform(stub.begin(), stub.end(), text.begin(), [](std::byte b) { return static_cast<char>(b); });
  const std::size_t found = text.find("This");
  // compareBytesToChars: the whole string, with a byte to spare after it.
  const auto matches = [&](std::string_view s) { return found + s.size() < text.size() && text.compare(found, s.size(), s) == 0; };
  if (found == std::string::npos) {
    asm_choice = Choice::Unknown;
  } else if (matches("This program must be run under Win32\r\n$")) {
    if (offset_choice == Choice::BorlandCpp) return borland_cpp;
    if (offset_choice == Choice::BorlandPascal) return borland_pascal;
    err_choice = Choice::BorlandUnk;
  } else if (matches("This program cannot be run in DOS mode.\r\r\n$")) {
    err_choice = Choice::GccVs;
  } else if (matches("This program cannot be run in DOS mode.$")) {
    err_choice = Choice::Clang;
  }
  if (err_choice == Choice::GccVs && asm_choice == Choice::GccVsClang && lfanew == 0x80) {
    if (is_golang(nt, p)) return golang;
    if (br.s32(static_cast<std::uint64_t>(lfanew + 12)) != 0) return gcc;
  } else if ((offset_choice == Choice::Clang || err_choice == Choice::Clang) && asm_choice == Choice::GccVsClang) {
    return clang;
  } else if (err_choice == Choice::Unknown || asm_choice == Choice::Unknown) {
    return unknown;
  }
  if (err_choice == Choice::BorlandUnk || asm_choice == Choice::BorlandUnk) return borland_unknown;
  if (nt.section_named("CODE") != nullptr) return borland_pascal;
  if (nt.section_named(".bss") != nullptr) return gcc;
  if (nt.section_named(".idata") == nullptr) return visual_studio;
  if (nt.section_named(".tls") != nullptr) return borland_cpp;
  return unknown;
}

}  // namespace geryon::loaders::pe
