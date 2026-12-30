#pragma once

// Go's build id and build info (ghidra.app.util.bin.format.golang), as the ELF and PE loaders
// read them: the reader is libs/formats' (formats::golang); what's here is the loaders' part, the
// program's memory as they see it and the structures they lay down.

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "geryon/formats/golang/build_info.hh"
#include "geryon/loaders/bytes.hh"
#include "geryon/loaders/loader.hh"
#include "types.hh"

namespace geryon::loaders::golang {

using formats::golang::BuildInfo;
using formats::golang::Failure;
using formats::golang::find_build_info;
using formats::golang::kBuildIdKey;
using formats::golang::kBuildIdLength;
using formats::golang::Memory;
using formats::golang::Module;
using formats::golang::program_info;
using formats::golang::read_build_id;
using formats::golang::read_build_info;

/// MemoryByteProvider's read of `length` bytes at `offset` in `space`: only initialized blocks'
/// bytes, an IoError past them.
[[nodiscard]] std::vector<std::byte> read_memory(const ProgramSink& sink, const std::string& space, std::uint64_t max_offset,
                                                 std::uint64_t offset, std::uint64_t length);
/// AbstractIntegerDataType.getUnsignedDataType(size, dtm): by the data organization's sizes.
[[nodiscard]] std::string unsigned_type(const std::map<std::string, int>& data_organization, int size);

/// The structure a reader's layout describes, as the loaders make it.
[[nodiscard]] detail::StructType struct_type(const formats::golang::Layout& layout);
/// GoBuildInfo's structure (none for a fallback one, which the loaders never read).
[[nodiscard]] detail::StructType build_info_type(const BuildInfo& info);
/// GoBuildId.toStructure.
[[nodiscard]] detail::StructType build_id_type();

}  // namespace geryon::loaders::golang
