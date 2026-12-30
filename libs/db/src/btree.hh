#pragma once

#include <functional>

#include "geryon/base/error.hh"
#include "geryon/db/store.hh"
#include "geryon/db/database.hh"
#include "geryon/db/schema.hh"

namespace geryon::db::detail {

/// Walks a table's B-tree from `root` in key order, decoding every record with `schema`.
/// Dispatches on each node's type byte (as NodeMgr does) after checking it suits the
/// schema's key; refuses revisited buffers (cycles) and depths beyond any real tree.
/// Stops early, successfully, when `visit` returns false.
[[nodiscard]] Result<void> walk_table(const BufferSource& file, const Schema& schema, int root,
                                      const std::function<bool(const Record&)>& visit,
                                      ScanStats* stats = nullptr);

}  // namespace geryon::db::detail
