#pragma once

// A versioned database item's versions: what VersionedDatabase keeps in a versioned
// item's directory. db.<current>.gbf holds the current version whole; for each earlier version
// still kept, ver.<v>.gbf (a VersionFile) holds that version's buffers that version v+1 changed,
// its free list and its header parameters. Reading version v lays ver.<v> … ver.<current-1> over
// the current file, the earliest that has a buffer giving it (VersionFileHandler).

#include <filesystem>
#include <memory>

#include "geryon/base/error.hh"
#include "geryon/db/buffer_file.hh"

namespace geryon::db {

struct ItemVersions {
  int min = 0;      ///< the oldest version that can be read
  int current = 0;  ///< the latest, db.<current>.gbf
};

/// The versions a versioned item's directory holds (Database.scanFiles): the highest db.<n>.gbf,
/// and the run of ver.<v>.gbf below it unbroken. NotFound where there's no db.<n>.gbf.
[[nodiscard]] Result<ItemVersions> item_versions(const std::filesystem::path& db_dir);

/// Version `version` of a versioned item, read-only, as LocalManagedBufferFile opens one: the
/// current file, or the version files laid over it with the original's buffer count, free list,
/// file id and parameters. The current version is its file as it is.
[[nodiscard]] Result<std::unique_ptr<BufferFile>> open_version(const std::filesystem::path& db_dir, int version);

}  // namespace geryon::db
