#include "geryon/project/user_data.hh"

#include <algorithm>
#include <filesystem>
#include <fstream>

#include <nlohmann/json.hpp>

#include "geryon/base/json_field.hh"
#include "geryon/db/database.hh"
#include "geryon/project/project.hh"

namespace geryon::project {

namespace {

constexpr std::string_view kFile = "USER_FILE_TRANSFORM_", kDirectory = "USER_DIRECTORY_TRANSFORM_", kLast = "LAST_PROGRAM_LOCATION";

// A SaveState XML's value of a named state: <STATE NAME="n" TYPE="…" VALUE="v" />.
std::optional<std::string> state_value(const std::string& xml, std::string_view name) {
  const std::string tag = "NAME=\"" + std::string(name) + "\"";
  const std::size_t at = xml.find(tag);
  if (at == std::string::npos) return std::nullopt;
  const std::size_t end = xml.find("/>", at);
  const std::size_t value = xml.find("VALUE=\"", at);
  if (value == std::string::npos || (end != std::string::npos && value > end)) return std::nullopt;
  const std::size_t from = value + 7, to = xml.find('"', from);
  if (to == std::string::npos) return std::nullopt;
  return xml.substr(from, to - from);
}

}  // namespace

UserData parse_user_data(std::map<std::string, std::string> properties) {
  UserData out;
  for (const auto& [key, value] : properties) {
    if (key.starts_with(kFile)) {
      // <id type>#<identifier hex>#<path>; the path may hold '#', the first two don't.
      const std::string rest = key.substr(kFile.size());
      const std::size_t one = rest.find('#'), two = one == std::string::npos ? std::string::npos : rest.find('#', one + 1);
      if (two == std::string::npos) continue;
      out.files.push_back({rest.substr(0, one), rest.substr(one + 1, two - one - 1), rest.substr(two + 1), value});
    } else if (key.starts_with(kDirectory)) {
      out.directories.emplace_back(key.substr(kDirectory.size()), value);
    } else if (key == kLast) {
      out.last_address = state_value(value, "_BYTE_ADDR");
      if (!out.last_address) out.last_address = state_value(value, "_ADDRESS");
    }
  }
  // The most specific directory first, as the transformer's reverse-ordered map.
  std::ranges::stable_sort(out.directories, [](const auto& a, const auto& b) { return a.first.size() > b.first.size(); });
  out.properties = std::move(properties);
  return out;
}

std::optional<std::string> resolve_source_path(const SourcePathMaps& maps, std::string_view path, std::string_view id_type, std::string_view identifier) {
  for (const UserData::FileTransform& f : maps.files) {
    if (f.path == path && f.id_type == id_type && f.identifier == identifier) return f.target;
  }
  const std::pair<std::string, std::string>* best = nullptr;
  for (const auto& d : maps.directories) {
    if (!path.starts_with(d.first)) continue;
    if (best == nullptr || d.first.size() > best->first.size()) best = &d;
  }
  if (best != nullptr) return best->second + std::string(path.substr(best->first.size()));
  if (maps.use_existing_path) return std::string(path);
  return std::nullopt;
}

std::optional<std::string> resolve_source_file(const SourcePathMaps& maps, std::string_view path, int id_type, std::span<const unsigned char> identifier) {
  static constexpr std::string_view kIdTypes[] = {"NONE", "UNKNOWN", "TIMESTAMP_64", "MD5", "SHA1", "SHA256", "SHA512"};
  const std::string_view type = id_type >= 0 && id_type < 7 ? kIdTypes[id_type] : "NONE";
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string hex;
  for (const unsigned char c : identifier) {
    hex += kDigits[c >> 4];
    hex += kDigits[c & 15];
  }
  return resolve_source_path(maps, path, type, hex);
}

SourcePathMaps source_path_maps(std::vector<UserData::FileTransform> own, const std::optional<UserData>& ghidra, const std::vector<std::string>& path_map,
                                bool use_existing_path) {
  SourcePathMaps maps;
  maps.use_existing_path = use_existing_path;
  maps.files = std::move(own);
  if (ghidra) {
    maps.files.insert(maps.files.end(), ghidra->files.begin(), ghidra->files.end());
    maps.directories = ghidra->directories;
  }
  for (const std::string& pair : path_map) {
    const std::size_t eq = pair.find('=');
    if (eq == std::string::npos || eq == 0) continue;
    std::string from = pair.substr(0, eq), to = pair.substr(eq + 1);
    if (!from.ends_with('/')) from += '/';
    if (!to.ends_with('/')) to += '/';
    maps.directories.emplace_back(std::move(from), std::move(to));
  }
  return maps;
}

std::vector<UserData::FileTransform> own_source_transforms(const std::filesystem::path& ui_state_file) {
  std::vector<UserData::FileTransform> out;
  std::ifstream in(ui_state_file, std::ios::binary);
  if (!in) return out;
  const nlohmann::json state = nlohmann::json::parse(in, nullptr, false);
  const nlohmann::json mine = json_object(state, "source_transforms");
  for (const auto& [path, target] : mine.items()) {
    if (target.is_string()) out.push_back({"NONE", "", path, target.get<std::string>()});
  }
  return out;
}

Result<UserData> read_user_data(const std::filesystem::path& database) {
  auto db = db::Database::open(database);
  if (!db) return std::unexpected(db.error());
  std::map<std::string, std::string> properties;
  if (const db::TableInfo* t = (*db)->find_table("Metadata")) {
    auto scanned = (*db)->scan(*t, [&](const db::Record& r) {
      if (r.values.size() >= 2 && !r.values[0].null) properties[r.values[0].bytes] = r.values[1].null ? std::string() : r.values[1].bytes;
      return true;
    });
    if (!scanned) return std::unexpected(scanned.error());
  }
  return parse_user_data(std::move(properties));
}

Result<std::optional<UserData>> read_user_data(const Project& project, const FileEntry& file) {
  const std::optional<ItemInfo> item = project.user_data(file);
  if (!item || item->data_dir.empty() || !std::filesystem::exists(item->data_dir)) return std::optional<UserData>{};
  auto read = read_user_data(item->data_dir);
  if (!read) return std::unexpected(read.error());
  return std::optional<UserData>(std::move(*read));
}

}  // namespace geryon::project
