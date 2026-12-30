#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/settings/store.hh"

namespace geryon::ghidra_env {

namespace keys {
inline constexpr settings::Key<std::string> install_dir{"ghidra.install_dir"};
inline constexpr settings::Key<settings::StringList> search_paths{"ghidra.search_paths"};
inline constexpr settings::Key<std::string> java_home{"ghidra.java_home"};
inline constexpr settings::Key<bool> read_preferences{"ghidra.read_preferences"};
}  // namespace keys

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

/// A Ghidra installation, read from its Ghidra/application.properties.
struct Install {
  std::filesystem::path root;
  std::string version;
  std::string revision;
  std::string build_date;
  int java_min = 0;
  std::map<std::string, std::string> properties;
  /// The matching compatibility profile, or nullptr if this release isn't supported.
  const compat::Profile* profile = nullptr;
};

/// Reads and validates an install directory (it must be a Ghidra application layout).
[[nodiscard]] Result<Install> read_install(const std::filesystem::path& root);

struct Rejected {
  std::filesystem::path path;
  std::string reason;
};

struct Discovery {
  std::optional<Install> selected;
  std::string selected_by;  ///< e.g. "setting ghidra.install_dir", "GHIDRA_INSTALL_DIR", "search /opt/ghidra*"
  std::vector<Rejected> rejected;
  std::optional<Error> error;  ///< set when nothing usable was found
};

/// Finds the Ghidra install to use. Precedence: the ghidra.install_dir setting, then
/// $GHIDRA_INSTALL_DIR, then the newest supported install matching ghidra.search_paths.
/// An explicitly configured install is never silently replaced by another one.
[[nodiscard]] Discovery discover(const settings::Store& store);

/// Ghidra's platform directory name for this build: "linux_x86_64" or "linux_arm_64".
[[nodiscard]] std::string_view platform_name();

struct NativeTool {
  std::string_view name;    ///< executable file name
  std::string_view module;  ///< module directory, relative to the install root
  bool required;            ///< Geryon can't work without it
  std::string_view purpose;
};

/// The native executables Geryon uses from a Ghidra install.
[[nodiscard]] std::span<const NativeTool> native_tools();

struct NativeLookup {
  const NativeTool* tool = nullptr;
  std::optional<std::filesystem::path> path;
  std::vector<std::filesystem::path> searched;
};

/// Looks in <module>/os/<platform>/ (release builds), then <module>/build/os/<platform>/
/// (what support/buildNatives produces, e.g. on arm64), like Ghidra's Application.getOSFile.
[[nodiscard]] NativeLookup find_native(const Install& install, const NativeTool& tool);

[[nodiscard]] std::filesystem::path processors_dir(const Install& install);

struct Java {
  std::filesystem::path executable;
  std::string version_text;  ///< e.g. "26.0.2"
  int major = 0;
};

/// Finds a JDK for the Java fallback: the ghidra.java_home setting, then
/// $JAVA_HOME, then `java` on PATH. Runs `java -version` to read its version.
[[nodiscard]] Result<Java> find_java(const settings::Store& store);

}  // namespace geryon::ghidra_env
