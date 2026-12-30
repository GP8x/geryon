#pragma once

#include <cstdint>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/store.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::db {

namespace keys {
inline constexpr settings::Key<std::string> unpack_dir{"db.unpack_dir"};
inline constexpr settings::Key<std::int64_t> max_unpacked_size{"db.max_unpacked_size"};
inline constexpr settings::Key<std::int64_t> max_undos{"db.max_undos"};
inline constexpr settings::Key<std::int64_t> backups_kept{"db.backups_kept"};
inline constexpr settings::Key<std::string> changed_buffers_dir{"db.changed_buffers_dir"};
inline constexpr settings::Key<std::int64_t> recovery_minutes{"recovery.snapshot_minutes"};
}  // namespace keys

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

/// The unpacking options the settings ask for.
[[nodiscard]] UnpackOptions unpack_options(const settings::Store& store);
/// How the settings ask databases being written to be kept.
[[nodiscard]] StoreOptions store_options(const settings::Store& store);

}  // namespace geryon::db
