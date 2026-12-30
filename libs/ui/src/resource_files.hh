#pragma once

#include <QString>

#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace geryon::ui::detail {

/// A theme or keymap file, by id (its name without .toml).
struct SourceFile {
  std::string text;
  std::string origin;  ///< the resource or file path, for diagnostics
  bool builtin = false;
};

/// The *.toml files of a compiled-in resource directory, then of `user_dirs` in order (each
/// sorted by name). A user file whose id is already taken is skipped with a diagnostic;
/// `kind` ("theme", "keymap") words it.
[[nodiscard]] std::map<std::string, SourceFile, std::less<>> collect_sources(
    const QString& resource_dir, const std::vector<std::filesystem::path>& user_dirs, std::string_view kind,
    std::vector<std::string>& diagnostics);

}  // namespace geryon::ui::detail
