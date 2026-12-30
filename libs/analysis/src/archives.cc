#include "archives.hh"

#include <array>
#include <utility>

namespace geryon::analysis {

std::map<std::string, std::filesystem::path> builtin_archives(const std::filesystem::path& install) {
  // Each module (Ghidra/<group>/<module>) with its data directory searched through.
  std::map<std::string, std::filesystem::path> out;
  std::error_code ec;
  for (const auto& group : std::filesystem::directory_iterator(install / "Ghidra", ec)) {
    for (const auto& module : std::filesystem::directory_iterator(group.path(), ec)) {
      const std::filesystem::path data = module.path() / "data";
      if (!std::filesystem::is_directory(data, ec)) continue;
      for (auto it = std::filesystem::recursive_directory_iterator(data, ec); !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (it->path().extension() == ".gdt" && it->is_regular_file(ec)) out.try_emplace(it->path().filename().string(), it->path());
      }
    }
  }
  return out;
}

std::optional<std::filesystem::path> find_archive_file(const std::filesystem::path& install, std::string name) {
  // getRemappedArchiveName: older names for the archives shipped now.
  constexpr std::array<std::pair<const char*, const char*>, 4> kRemapped{{{"windows_vs12.gdt", "windows_vs12_32.gdt"},
                                                                          {"windows_vs.gdt", "windows_vs12_32.gdt"},
                                                                          {"windows_VS9.gdt", "windows_vs12_32.gdt"},
                                                                          {"generic_C_lib.gdt", "generic_clib.gdt"}}};
  if (!name.ends_with(".gdt")) name += ".gdt";
  for (char& c : name) {
    if (c == '\\') c = '/';
  }
  if (name.find(':') != std::string::npos || name.front() == '/') return std::nullopt;
  if (name.starts_with(".")) {
    name.erase(0, 1);
  } else {
    name = "/" + name;  // ensure we match on whole path element name
  }
  std::error_code ec;
  for (const auto& [file_name, path] : builtin_archives(install)) {
    if (path.generic_string().ends_with(name) && std::filesystem::exists(path, ec)) return path;
  }
  for (const auto& [from, to] : kRemapped) {
    if (name.substr(1) == from) return find_archive_file(install, to);
  }
  return std::nullopt;
}

Result<OpenArchive> open_archive_file(const std::filesystem::path& file, const compat::Profile& profile) {
  OpenArchive out;
  out.name = file.stem().string();
  auto db = db::Database::open(file);
  if (!db) return std::unexpected(db.error());
  auto types = program::DataTypeManager::open_archive(**db, profile, out.name);
  if (!types) return std::unexpected(types.error());
  out.db = std::move(*db);
  out.types = std::make_unique<program::DataTypeManager>(std::move(*types));
  return out;
}

}  // namespace geryon::analysis
