#pragma once

#include <cstddef>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/store.hh"

namespace geryon::db::detail {

/// Reads a chained buffer (ChainedBuffer.java) starting at `first_id`: either one data
/// node (type 9: length, data) or an index node chain (type 8: length, next index id,
/// data buffer ids) over data nodes (type, data). A negative length means the data is
/// XOR-masked. Refuses sizes over `max_size`.
[[nodiscard]] Result<std::vector<std::byte>> read_chained(const BufferSource& file, int first_id,
                                                          std::size_t max_size);

/// The first buffers of every chained buffer in the file, ascending: DBBuffers (memory,
/// file bytes) and indirect records alike. A head is an in-use type 8 buffer whose length
/// field is not -1 (later index buffers carry -1 there), or a type 9 buffer that no head's
/// live index slots name (stale slots left by a shrink are ignored). Buffer 0 (DBParms)
/// is not one.
[[nodiscard]] std::vector<int> chained_buffer_heads(const BufferSource& file);

/// A chained buffer's shape: size, masking, data offset and space per data buffer, and the
/// data buffer ids (-1 for parts never written).
[[nodiscard]] Result<void> chained_layout(const BufferSource& file, int first_id, std::uint64_t& size, bool& masked,
                                          int& data_base, std::uint64_t& data_space, std::vector<std::int32_t>& ids);

}  // namespace geryon::db::detail
