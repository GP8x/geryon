#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/db/buffer_file.hh"

namespace geryon::db {

/// The header of a packed database (*.gdt, *.gzf; ItemSerializer.java): a Java object
/// stream carrying these fields, followed by a ZIP whose one deflated entry, FOLDER_ITEM,
/// is the item's buffer file.
struct PackedHeader {
  std::string item_name;
  std::string content_type;  ///< e.g. "Program", "Archive"
  int file_type = 0;
  std::int64_t length = 0;  ///< size of the buffer file inside
};

struct UnpackOptions {
  /// Where the unpacked buffer file lives while open: an unnamed file (O_TMPFILE) that
  /// disappears when closed. Empty means <user cache dir>/tmp; memory when that fails.
  std::filesystem::path scratch_dir;
  /// Refuse packed files whose content is larger than this.
  std::uint64_t max_size = std::uint64_t{64} << 30;
};

[[nodiscard]] Result<PackedHeader> read_packed_header(const std::filesystem::path& path);

/// Packs a buffer file as ItemSerializer.outputItem does: the header (whose length is taken from
/// the file), then a ZIP of one deflated entry, FOLDER_ITEM, closed with a data descriptor and no
/// central directory, as Ghidra writes it. Written beside `out` and renamed into place, so a
/// failure leaves whatever was there.
[[nodiscard]] Result<void> write_packed(const std::filesystem::path& buffer_file, const std::filesystem::path& out, PackedHeader header);

/// Unpacks a packed database and opens the buffer file inside it. The CRC and length
/// recorded in the archive are checked.
[[nodiscard]] Result<std::unique_ptr<BufferFile>> unpack(const std::filesystem::path& path,
                                                         const UnpackOptions& options);

}  // namespace geryon::db
