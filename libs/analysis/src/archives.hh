#pragma once

// The data type archives the Ghidra install ships (DataTypeArchiveUtility.GHIDRA_ARCHIVES and
// ApplyDataArchiveAnalyzer's built-in GDTs), and opening one read-only as a FileDataTypeManager.

#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/program/data_types.hh"

namespace geryon::analysis {

/// Application.findFilesByExtensionInApplication(".gdt"): each module's data files of the install,
/// by file name (the first of a name kept).
[[nodiscard]] std::map<std::string, std::filesystem::path> builtin_archives(const std::filesystem::path& install);

/// DataTypeArchiveUtility.findArchiveFile: the install's archive whose path ends with the name (a
/// ".gdt" added), whole path elements only, or under a remapped name; none for an absolute one.
[[nodiscard]] std::optional<std::filesystem::path> find_archive_file(const std::filesystem::path& install, std::string name);

/// A FileDataTypeManager opened read-only: its database and the types in it, named as Ghidra names
/// it (the file's name without ".gdt").
struct OpenArchive {
  std::string name;
  std::unique_ptr<db::Database> db;
  std::unique_ptr<program::DataTypeManager> types;
};
[[nodiscard]] Result<OpenArchive> open_archive_file(const std::filesystem::path& file, const compat::Profile& profile);

}  // namespace geryon::analysis
