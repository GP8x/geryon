#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace geryon::program {

/// AndroidElfRelocationTableDataType's components, as its getAllComponents reads them: the
/// table's length (DynamicDataType.getLength) and where each explicit relocation offset is, with
/// the offset it gives (AndroidElfRelocationOffset's value, before any image base adjustment).
struct AndroidRelocationTable {
  struct Offset {
    std::int64_t at = 0;     ///< from the table's start
    std::int64_t value = 0;  ///< the relocation offset
  };
  std::int64_t length = 0;
  std::vector<Offset> offsets;
};

/// A MemBuffer: the byte `offset` into it, none where memory ends.
using ByteAt = std::function<std::optional<std::uint8_t>(std::uint64_t offset)>;

/// None where Java's getAllComponents gives null (no "APS2", or a read past memory).
[[nodiscard]] std::optional<AndroidRelocationTable> android_relocation_table(const ByteAt& byte_at);

/// PEx64UnwindInfoDataType's packed UNWIND_INFO: its length (the last component's end) and where
/// its ImageBaseOffset32 components are. None where a byte it reads isn't in memory.
struct UnwindInfoLayout {
  std::int64_t length = 0;
  std::vector<std::int64_t> image_base_offsets;
};
[[nodiscard]] std::optional<UnwindInfoLayout> pex64_unwind_info(const ByteAt& byte_at);

}  // namespace geryon::program
