#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"

namespace geryon {

[[nodiscard]] Result<std::string> read_text_file(const std::filesystem::path& path);

/// Writes `content` to a temporary file in the same directory, fsyncs it, then renames it
/// over `path`, so readers never see a partial file. Creates parent directories.
[[nodiscard]] Result<void> write_file_atomic(const std::filesystem::path& path,
                                             std::string_view content);

}  // namespace geryon
