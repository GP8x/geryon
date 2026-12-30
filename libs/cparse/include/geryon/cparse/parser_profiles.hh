#pragma once

// Parser profiles as the Parse C Source dialog keeps them: Ghidra's shipped ones, read only, and
// the user's own, in Ghidra's .prf format under the user's configuration directory, so either tool
// reads them. What Geryon keeps of a profile besides (its path maps and its mode) is in a file of
// its own beside it, a shipped profile's under the user's directory too.

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/cparse/parse_front.hh"
#include "geryon/cparse/parse_job.hh"

namespace geryon::cparse {

enum class ProfileOrigin : std::uint8_t { Shipped, User };

/// A profile the dialog lists: its name (the file's, without .prf), where it's from and its file.
struct ProfileEntry {
  std::string name;
  ProfileOrigin origin = ProfileOrigin::User;
  std::filesystem::path file;
};

/// Where the user's profiles go: paths::user_config_dir()/parser-profiles.
[[nodiscard]] std::filesystem::path user_profiles_dir();
/// Where a Ghidra install ships its profiles.
[[nodiscard]] std::filesystem::path shipped_profiles_dir(const std::filesystem::path& ghidra_install);

/// The shipped profiles (none without an install), then the user's, each by name.
[[nodiscard]] std::vector<ProfileEntry> list_profiles(const std::filesystem::path& shipped_dir, const std::filesystem::path& user_dir);

/// ParseDialog's profile text: the files, the options, the include paths, then the language and
/// the compiler spec, each section ended by a blank line, as the shipped ones are written.
[[nodiscard]] std::string write_profile(const ParserProfile& profile);
/// Writes a profile, replacing the file only once the new one is whole.
[[nodiscard]] Result<void> save_profile(const std::filesystem::path& file, const ParserProfile& profile);

/// What's kept of a profile besides it.
struct ProfileExtras {
  std::vector<PathMap> maps;
  /// A user profile's mode; none for one that takes the default (and always for a shipped one).
  std::optional<ParseMode> mode;
};
/// Where `entry`'s extras are: <name>.toml beside a user profile, shipped/<name>.toml under the
/// user's directory for a shipped one.
[[nodiscard]] std::filesystem::path extras_file(const std::filesystem::path& user_dir, const ProfileEntry& entry);
/// Nothing for a file that isn't there.
[[nodiscard]] Result<ProfileExtras> load_extras(const std::filesystem::path& file);
[[nodiscard]] Result<void> save_extras(const std::filesystem::path& file, const ProfileExtras& extras);

/// The mode a profile parses in: a shipped one's Ghidra's; a user's its own, else
/// `fallback` (the parser.mode setting).
[[nodiscard]] ParseMode profile_mode(const ProfileEntry& entry, const ProfileExtras& extras, ParseMode fallback);
/// The same for a parse named by its profile's file (the API's, the CLI's): Ghidra's for one in a
/// Ghidra install's parserprofiles, a user profile's own mode (its <name>.toml beside it), else
/// the standards mode; the standards mode without a profile.
[[nodiscard]] ParseMode profile_file_mode(const std::optional<std::filesystem::path>& profile);

/// `base`, or "base (2)", "base (3)"… : the first the user hasn't a profile of.
[[nodiscard]] std::string unused_profile_name(const std::filesystem::path& user_dir, std::string_view base);
/// The first edit of a shipped profile: a copy of it among the user's, under an unused name, its
/// maps with it and its mode Ghidra's, as it was.
[[nodiscard]] Result<ProfileEntry> copy_to_user(const ProfileEntry& shipped, const std::filesystem::path& user_dir);
/// A user profile and its extras gone.
[[nodiscard]] Result<void> delete_user_profile(const std::filesystem::path& user_dir, const ProfileEntry& entry);
/// A user profile renamed, its extras with it. Fails where the name is taken.
[[nodiscard]] Result<ProfileEntry> rename_user_profile(const std::filesystem::path& user_dir, const ProfileEntry& entry, const std::string& name);

}  // namespace geryon::cparse
