#include "geryon/base/paths.hh"

#include <pwd.h>
#include <unistd.h>

#include <cstdlib>

namespace geryon::paths {

namespace fs = std::filesystem;

namespace {

/// Absolute value of an environment variable, or empty (the XDG spec says to ignore
/// relative values).
fs::path env_dir(const char* name) {
  const char* v = std::getenv(name);
  if (v == nullptr || *v == '\0') return {};
  fs::path p(v);
  return p.is_absolute() ? p : fs::path{};
}

fs::path xdg(const char* var, const char* fallback_under_home) {
  fs::path p = env_dir(var);
  return p.empty() ? home() / fallback_under_home : p;
}

}  // namespace

fs::path home() {
  if (fs::path h = env_dir("HOME"); !h.empty()) return h;
  if (const passwd* pw = ::getpwuid(::getuid()); pw != nullptr && pw->pw_dir != nullptr) {
    return pw->pw_dir;
  }
  return "/";
}

fs::path expand_user(std::string_view path) {
  if (path == "~") return home();
  if (path.starts_with("~/")) return home() / path.substr(2);
  return fs::path(path);
}

fs::path config_home() { return xdg("XDG_CONFIG_HOME", ".config"); }
fs::path data_home() { return xdg("XDG_DATA_HOME", ".local/share"); }
fs::path state_home() { return xdg("XDG_STATE_HOME", ".local/state"); }
fs::path cache_home() { return xdg("XDG_CACHE_HOME", ".cache"); }

fs::path user_config_dir() { return config_home() / "geryon"; }
fs::path user_data_dir() { return data_home() / "geryon"; }
fs::path user_state_dir() { return state_home() / "geryon"; }
fs::path user_cache_dir() { return cache_home() / "geryon"; }

fs::path system_config_dir() {
  if (fs::path p = env_dir("GERYON_SYSTEM_CONFIG_DIR"); !p.empty()) return p;
  return "/etc/geryon";
}

}  // namespace geryon::paths
