#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/base/error.hh"

namespace geryon::ai {

/// What a model's tokens cost, in dollars a million: what a profile says, or what probing
/// found where the endpoint says (OpenRouter's model list does). Cached prompt tokens cost
/// `cached` where it's known, else as the rest of the prompt.
struct Prices {
  double prompt = 0;
  double completion = 0;
  std::optional<double> cached;

  [[nodiscard]] nlohmann::json to_json() const;
  [[nodiscard]] static std::optional<Prices> from_json(const nlohmann::json& j);
};

/// An endpoint and a model, as the user named them: ~/.config/geryon/ai.toml's
/// [[profile]] tables.
struct Profile {
  std::string name;
  std::string base_url;  ///< "http://10.0.0.5:8000/v1"
  std::string model;
  /// Where its key is: "secret:<name>" in the Secret Service, "env:<NAME>" in the environment,
  /// or none. Never the key itself.
  std::string api_key;
  int max_concurrency = 4;
  std::optional<int> context_window;  ///< probed where it isn't given
  /// Fields every request's body has (vLLM's chat_template_kwargs, a gateway's routing …).
  nlohmann::json extra_body = nlohmann::json::object();
  std::map<std::string, std::string> headers;  ///< more headers, by name
  /// What probing finds, overridden by hand: {"tools": false, "json_schema": true …}.
  nlohmann::json capabilities = nlohmann::json::object();
  /// Its prices, where the user gives them; else probing's, where it found them.
  std::optional<Prices> prices;
  /// May suggest names in the background, for each function opened (ghost names).
  bool ghost_names = false;
};

/// The profiles, and which one each role uses.
struct Profiles {
  std::vector<Profile> profiles;
  std::map<std::string, std::string> roles;  ///< "chat", "batch", "embed" → a profile's name

  [[nodiscard]] const Profile* find(std::string_view name) const;
  /// A role's profile: the one it names, else the first there is; none with no profiles.
  [[nodiscard]] const Profile* for_role(std::string_view role) const;
  /// A profile by its name, or a role's ("chat", "batch", "embed", or one `roles` names): none
  /// if neither. What a setting that names either means.
  [[nodiscard]] const Profile* resolve(std::string_view name_or_role) const;
};

/// Where the user's profiles are: ai.toml in Geryon's configuration directory.
[[nodiscard]] std::filesystem::path profiles_path();
/// Reads profiles from TOML text; `source` is what errors call it. A profile with no name,
/// base_url or model, two of one name, a role naming none, or a key given in the file are errors.
/// An endpoint's base URL from what was typed: "http://" where it gives no scheme, "/v1" where
/// it gives no path ("localhost:8000" is "http://localhost:8000/v1"); no trailing slash.
[[nodiscard]] std::string endpoint_url(std::string_view typed);
/// A new profile's name for an endpoint: its host ("gateway.example", "localhost"), with "-2",
/// "-3" … where a profile has that name.
[[nodiscard]] std::string profile_name_for(std::string_view base_url, const Profiles& taken);

[[nodiscard]] Result<Profiles> parse_profiles(std::string_view toml, std::string_view source);
/// Reads the file; one that isn't there is no profiles.
[[nodiscard]] Result<Profiles> load_profiles(const std::filesystem::path& path = profiles_path());
/// The profiles as TOML, as parse_profiles reads them.
[[nodiscard]] std::string to_toml(const Profiles& profiles);
/// Writes them, whole, in place of what the file had.
[[nodiscard]] Result<void> save_profiles(const Profiles& profiles, const std::filesystem::path& path = profiles_path());

}  // namespace geryon::ai
