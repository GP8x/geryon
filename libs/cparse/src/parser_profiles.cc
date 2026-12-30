#include "geryon/cparse/parser_profiles.hh"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <sstream>
#include <system_error>

#include "geryon/base/file.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/toml.hh"

namespace geryon::cparse {

namespace {

constexpr std::string_view kExtension = ".prf";

std::vector<ProfileEntry> profiles_in(const std::filesystem::path& dir, ProfileOrigin origin) {
  std::vector<ProfileEntry> out;
  std::error_code ec;
  if (dir.empty() || !std::filesystem::is_directory(dir, ec)) return out;
  for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    if (!it->is_regular_file(ec) || it->path().extension() != kExtension) continue;
    out.push_back({it->path().stem().string(), origin, it->path()});
  }
  std::ranges::sort(out, {}, &ProfileEntry::name);
  return out;
}

}  // namespace

std::filesystem::path user_profiles_dir() { return paths::user_config_dir() / "parser-profiles"; }

std::filesystem::path shipped_profiles_dir(const std::filesystem::path& ghidra_install) {
  if (ghidra_install.empty()) return {};
  return ghidra_install / "Ghidra" / "Features" / "Base" / "data" / "parserprofiles";
}

std::vector<ProfileEntry> list_profiles(const std::filesystem::path& shipped_dir, const std::filesystem::path& user_dir) {
  std::vector<ProfileEntry> out = profiles_in(shipped_dir, ProfileOrigin::Shipped);
  std::vector<ProfileEntry> mine = profiles_in(user_dir, ProfileOrigin::User);
  out.insert(out.end(), std::make_move_iterator(mine.begin()), std::make_move_iterator(mine.end()));
  return out;
}

std::string write_profile(const ParserProfile& profile) {
  std::string out;
  for (const auto& f : profile.files) out += f + "\n";
  out += "\n";
  for (std::size_t at = 0; at < profile.options.size();) {
    const auto nl = profile.options.find('\n', at);
    const std::string line = profile.options.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
    at = nl == std::string::npos ? profile.options.size() : nl + 1;
    // A blank line would end the section: what's blank isn't an option.
    if (line.find_first_not_of(" \t\r") != std::string::npos) out += line + "\n";
  }
  out += "\n";
  for (const auto& i : profile.include_paths) out += i + "\n";
  out += "\n";
  if (profile.language) {
    out += *profile.language + "\n\n";
    if (profile.compiler) out += *profile.compiler + "\n";
  }
  return out;
}

Result<void> save_profile(const std::filesystem::path& file, const ParserProfile& profile) {
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  return write_file_atomic(file, write_profile(profile));
}

std::filesystem::path extras_file(const std::filesystem::path& user_dir, const ProfileEntry& entry) {
  if (entry.origin == ProfileOrigin::Shipped) return user_dir / "shipped" / (entry.name + ".toml");
  return user_dir / (entry.name + ".toml");
}

Result<ProfileExtras> load_extras(const std::filesystem::path& file) {
  ProfileExtras out;
  std::error_code ec;
  if (!std::filesystem::exists(file, ec)) return out;
  std::ifstream in(file, std::ios::binary);
  if (!in) return fail(Errc::Io, "can't read " + file.string());
  const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  toml::table root;
  try {
    root = toml::parse(text, file.string());
  } catch (const toml::parse_error& e) {
    return fail(Errc::Parse, file.string() + ": " + std::string(e.description()));
  }
  if (const auto mode = root["mode"].value<std::string>()) {
    const auto m = mode_named(*mode);
    if (!m) return fail(Errc::Parse, file.string() + ": mode is ghidra or standard, not " + *mode);
    out.mode = *m;
  }
  if (const toml::array* maps = root["map"].as_array()) {
    for (const toml::node& node : *maps) {
      const toml::table* t = node.as_table();
      if (t == nullptr) continue;
      const auto from = (*t)["from"].value<std::string>();
      const auto to = (*t)["to"].value<std::string>();
      if (!from || from->empty() || !to) return fail(Errc::Parse, file.string() + ": a map has a from and a to");
      out.maps.push_back({*from, *to});
    }
  }
  return out;
}

Result<void> save_extras(const std::filesystem::path& file, const ProfileExtras& extras) {
  toml::table root;
  if (extras.mode) root.insert_or_assign("mode", std::string(mode_name(*extras.mode)));
  toml::array maps;
  for (const PathMap& m : extras.maps) {
    toml::table t;
    t.insert_or_assign("from", m.from);
    t.insert_or_assign("to", m.to);
    maps.push_back(std::move(t));
  }
  if (!maps.empty()) root.insert_or_assign("map", std::move(maps));
  std::ostringstream out;
  out << "# Geryon's own of a parser profile: its path maps and its mode.\n" << root << "\n";
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  return write_file_atomic(file, out.str());
}

ParseMode profile_mode(const ProfileEntry& entry, const ProfileExtras& extras, ParseMode fallback) {
  if (entry.origin == ProfileOrigin::Shipped) return ParseMode::Ghidra;
  return extras.mode.value_or(fallback);
}

ParseMode profile_file_mode(const std::optional<std::filesystem::path>& profile) {
  if (!profile) return ParseMode::Standard;
  if (profile->parent_path().filename() == "parserprofiles") return ParseMode::Ghidra;
  std::filesystem::path extras = *profile;
  extras.replace_extension(".toml");
  const auto loaded = load_extras(extras);
  return loaded && loaded->mode ? *loaded->mode : ParseMode::Standard;
}

std::string unused_profile_name(const std::filesystem::path& user_dir, std::string_view base) {
  std::error_code ec;
  std::string name(base);
  for (int n = 2; std::filesystem::exists(user_dir / (name + std::string(kExtension)), ec); ++n) name = std::string(base) + " (" + std::to_string(n) + ")";
  return name;
}

Result<ProfileEntry> copy_to_user(const ProfileEntry& shipped, const std::filesystem::path& user_dir) {
  auto profile = load_profile(shipped.file);
  if (!profile) return std::unexpected(profile.error());
  ProfileEntry mine{unused_profile_name(user_dir, shipped.name), ProfileOrigin::User, {}};
  mine.file = user_dir / (mine.name + std::string(kExtension));
  // As shipped, byte for byte, so Ghidra reads the copy as it read the original.
  std::ifstream in(shipped.file, std::ios::binary);
  if (!in) return fail(Errc::Io, "can't read " + shipped.file.string());
  const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  std::error_code ec;
  std::filesystem::create_directories(user_dir, ec);
  if (auto w = write_file_atomic(mine.file, text); !w) return std::unexpected(w.error());
  auto extras = load_extras(extras_file(user_dir, shipped));
  if (!extras) return std::unexpected(extras.error());
  extras->mode = ParseMode::Ghidra;  // a copy of a shipped profile keeps its mode
  if (auto w = save_extras(extras_file(user_dir, mine), *extras); !w) return std::unexpected(w.error());
  return mine;
}

Result<void> delete_user_profile(const std::filesystem::path& user_dir, const ProfileEntry& entry) {
  if (entry.origin != ProfileOrigin::User) return fail(Errc::PermissionDenied, "a shipped profile can't be deleted");
  std::error_code ec;
  std::filesystem::remove(entry.file, ec);
  if (ec) return fail(Errc::Io, "can't delete " + entry.file.string() + ": " + ec.message());
  std::filesystem::remove(extras_file(user_dir, entry), ec);
  return {};
}

Result<ProfileEntry> rename_user_profile(const std::filesystem::path& user_dir, const ProfileEntry& entry, const std::string& name) {
  if (entry.origin != ProfileOrigin::User) return fail(Errc::PermissionDenied, "a shipped profile can't be renamed");
  if (name.empty() || name.find('/') != std::string::npos) return fail(Errc::InvalidArgument, "a profile's name can't be empty or hold a /");
  ProfileEntry renamed{name, ProfileOrigin::User, user_dir / (name + std::string(kExtension))};
  std::error_code ec;
  if (std::filesystem::exists(renamed.file, ec)) return fail(Errc::InvalidArgument, "there's a profile called " + name + " already");
  std::filesystem::rename(entry.file, renamed.file, ec);
  if (ec) return fail(Errc::Io, "can't rename " + entry.file.string() + ": " + ec.message());
  const auto extras = extras_file(user_dir, entry);
  if (std::filesystem::exists(extras, ec)) std::filesystem::rename(extras, extras_file(user_dir, renamed), ec);
  return renamed;
}

}  // namespace geryon::cparse
