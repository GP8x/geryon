// Fuzzes Go's readers in libs/formats (formats::golang): the build info and build id, the API
// snapshot JSON and its patches, symbol names and version sets. The first byte picks the reader;
// the rest is its input.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/golang/api_snapshot.hh"
#include "geryon/formats/golang/build_info.hh"
#include "geryon/formats/golang/symbol_name.hh"
#include "geryon/formats/golang/version.hh"

using namespace geryon::formats;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 1) return 0;
  const std::uint8_t which = data[0] % 6;
  const std::string_view text(reinterpret_cast<const char*>(data + 1), size - 1);
  std::vector<std::byte> bytes(size - 1);
  for (std::size_t i = 1; i < size; ++i) bytes[i - 1] = static_cast<std::byte>(data[i]);
  switch (which) {
    case 0: {
      const ByteProvider p = ByteProvider::from_bytes(bytes, "fuzz");
      golang::Memory memory;
      // The older form's strings, read from the same bytes.
      memory.read = [&](std::uint64_t at, std::uint64_t length) {
        const std::span<const std::byte> got = p.read(at, length);
        return std::vector<std::byte>(got.begin(), got.end());
      };
      memory.unsigned_type = [](int) { return std::string("undefined"); };
      for (const bool little : {true, false}) {
        try {
          BinaryReader r(p, little);
          const golang::BuildInfo info = golang::read_build_info(r, little, memory);
          (void)golang::program_info(info);
        } catch (const IoError&) {
        } catch (const golang::Failure&) {
        }
      }
      (void)golang::find_build_info(bytes, 512);
      break;
    }
    case 1:
      if (bytes.size() >= golang::kBuildIdLength) (void)golang::read_build_id(std::span<const std::byte>(bytes).first(golang::kBuildIdLength));
      break;
    case 2:
      (void)golang::read_api_snapshot(text, golang::arch_search_order("amd64", "linux"), golang::GoVer::parse("1.21.0"));
      break;
    case 3: {
      const std::size_t split = text.find('\x01');
      if (split != std::string_view::npos) (void)golang::apply_json_patch(text.substr(0, split), text.substr(split + 1));
      break;
    }
    case 4: {
      const golang::SymbolName n = golang::SymbolName::parse(text);
      (void)n.stripped_symbol_string();
      (void)n.as_non_ptr_receiver();
      (void)n.shapeless_generics();
      if (n.has_receiver()) (void)n.receiver_type_name();
      (void)golang::SymbolName::parse_type_name(text, std::string("pkg/path"));
      break;
    }
    default:
      if (auto set = golang::GoVerSet::parse(text)) (void)set->contains(golang::GoVer::parse(text));
      (void)golang::GoVerRange::parse(text).contains(golang::GoVer::parse(text));
      break;
  }
  return 0;
}
