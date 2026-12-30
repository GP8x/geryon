#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::project {

class Project;
struct FileEntry;

/// What Ghidra keeps of a program per user (ProgramUserDataDB, the "user" file system's
/// udf_<file id>), as Geryon reads it: its string properties (the database's Metadata
/// table: ID; Key, Value), and from them the source path transforms (UserDataPathTransformer)
/// and the last location (ProgramStartingLocationPlugin). Geryon never writes it.
struct UserData {
  std::map<std::string, std::string> properties;
  /// USER_FILE_TRANSFORM_<id type>#<identifier hex>#<path> → the path it is read from.
  struct FileTransform {
    std::string id_type;     ///< NONE, MD5 …
    std::string identifier;  ///< hex, lowercase
    std::string path, target;
  };
  std::vector<FileTransform> files;
  /// USER_DIRECTORY_TRANSFORM_<dir/> → <dir/>, the longest first (UserDataPathTransformer's order).
  std::vector<std::pair<std::string, std::string>> directories;
  /// LAST_PROGRAM_LOCATION's address as its SaveState says it: _BYTE_ADDR, else _ADDRESS.
  std::optional<std::string> last_address;
};

/// Where a source file is read from (SourcePathTransformer.getTransformedPath), from the maps of
/// Ghidra's user data, Geryon's own per program and the `sources.path_map` setting: a
/// transform of the file itself first (by its id type, identifier and path), then the most
/// specific directory, then the path as it is when `use_existing_path`.
struct SourcePathMaps {
  std::vector<UserData::FileTransform> files;
  std::vector<std::pair<std::string, std::string>> directories;  ///< "/from/" → "/to/", any order
  bool use_existing_path = true;
};
[[nodiscard]] std::optional<std::string> resolve_source_path(const SourcePathMaps& maps, std::string_view path, std::string_view id_type = "NONE",
                                                             std::string_view identifier = {});
/// The same for a source file as the program records it: its id type by SourceFileIdType's
/// index (NONE, UNKNOWN, TIMESTAMP_64, MD5, SHA1, SHA256, SHA512) and its identifier's bytes.
[[nodiscard]] std::optional<std::string> resolve_source_file(const SourcePathMaps& maps, std::string_view path, int id_type, std::span<const unsigned char> identifier);
/// A program's maps, in the order they're tried: Geryon's own transforms (`own`), Ghidra's from its
/// user data, then `path_map` ("from=to" directories, the sources.path_map setting).
[[nodiscard]] SourcePathMaps source_path_maps(std::vector<UserData::FileTransform> own, const std::optional<UserData>& ghidra,
                                              const std::vector<std::string>& path_map, bool use_existing_path);
/// Geryon's own transforms of a program's files, as its window state keeps them (the
/// "source_transforms" object of ui/programs/<file id>.json): none where there are none.
[[nodiscard]] std::vector<UserData::FileTransform> own_source_transforms(const std::filesystem::path& ui_state_file);

/// The properties read into the transforms and the last location.
[[nodiscard]] UserData parse_user_data(std::map<std::string, std::string> properties);
/// A file's per-user data; none where the project has none for it.
[[nodiscard]] Result<std::optional<UserData>> read_user_data(const Project& project, const FileEntry& file);
/// The same from the item's database directory (~NNNNNNNN.db) or file.
[[nodiscard]] Result<UserData> read_user_data(const std::filesystem::path& database);

}  // namespace geryon::project
