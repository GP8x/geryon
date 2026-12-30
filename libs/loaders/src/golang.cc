#include "golang.hh"

#include <algorithm>
#include <array>
#include <cstdio>

namespace geryon::loaders::golang {

namespace {

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

}  // namespace

std::vector<std::byte> read_memory(const ProgramSink& sink, const std::string& space, std::uint64_t max_offset, std::uint64_t offset,
                                   std::uint64_t length) {
  const std::vector<BlockInfo> blocks = sink.blocks();
  std::vector<std::byte> out;
  for (std::uint64_t done = 0; done < length;) {
    const std::uint64_t here = offset + done;
    const auto fail = [&]() { return IoError("Unable to read bytes at " + hex(here)); };
    if (here < offset || here > max_offset) throw fail();
    const auto block = std::ranges::find_if(blocks, [&](const BlockInfo& b) { return b.contains({space, here}); });
    if (block == blocks.end() || !block->initialized) throw fail();
    const std::uint64_t run = std::min(length - done, block->start.offset + block->length - here);
    auto got = sink.read({space, here}, static_cast<std::size_t>(run));
    if (!got) throw fail();
    out.insert(out.end(), got->begin(), got->end());
    done += run;
  }
  return out;
}

std::string unsigned_type(const std::map<std::string, int>& data_organization, int size) {
  if (size < 1) return "undefined";
  const auto sized = [&](const char* key, int fallback) {
    const auto it = data_organization.find(key);
    return it != data_organization.end() ? it->second : fallback;
  };
  if (size == sized("integer_size", 4)) return "uint";
  if (size == sized("short_size", 2)) return "ushort";
  if (size == sized("long_size", 4)) return "ulong";
  if (size == sized("long_long_size", 8)) return "ulonglong";
  static constexpr std::array<const char*, 8> kFixed = {"byte", "word", "uint3", "dword", "uint5", "uint6", "uint7", "qword"};
  return kFixed[static_cast<std::size_t>(size - 1)];
}

detail::StructType struct_type(const formats::golang::Layout& layout) {
  detail::StructType t(layout.path);
  for (const formats::golang::Layout::Field& f : layout.fields) t.add(f.type, f.name, f.comment, f.length);
  return t;
}

detail::StructType build_info_type(const BuildInfo& info) { return struct_type(info.layout.value_or(formats::golang::Layout{})); }

detail::StructType build_id_type() { return struct_type(formats::golang::build_id_layout()); }

}  // namespace geryon::loaders::golang
