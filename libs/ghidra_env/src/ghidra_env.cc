#include "geryon/ghidra_env/ghidra_env.hh"

#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <regex>

#include "geryon/base/file.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/process.hh"
#include "geryon/base/strings.hh"
#include "geryon/base/version.hh"

namespace geryon::ghidra_env {

namespace fs = std::filesystem;

Result<void> register_settings(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  {
    Spec s;
    s.key = std::string(keys::install_dir.name);
    s.type = Type::Path;
    s.default_value = std::string();
    s.category = "Ghidra";
    s.doc = "Ghidra installation to use. Empty means detect it from GHIDRA_INSTALL_DIR or the "
            "search paths.";
    s.scopes = settings::kSystemAndUser;  // never a project's: Geryon runs programs from there
    s.apply = settings::Apply::Restart;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::search_paths.name);
    s.type = Type::List;
    s.default_value = settings::StringList{"/opt/ghidra*", "~/ghidra*"};
    s.category = "Ghidra";
    s.doc = "Glob patterns searched for Ghidra installations when ghidra.install_dir is empty; "
            "the newest supported release wins.";
    s.scopes = settings::kSystemAndUser;
    s.apply = settings::Apply::Restart;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::java_home.name);
    s.type = Type::Path;
    s.default_value = std::string();
    s.category = "Ghidra";
    s.doc = "JDK used to run headless Ghidra for the Java fallback and the test oracle. Empty "
            "means JAVA_HOME, then java on PATH.";
    s.scopes = settings::kSystemAndUser;
    s.apply = settings::Apply::Restart;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::read_preferences.name);
    s.type = Type::Bool;
    s.default_value = true;
    s.category = "Ghidra";
    s.doc = "Whether the Ghidra install's preferences, read only, stand in for the settings Geryon "
            "shares with Ghidra (where debug files, PDB symbol stores and Function ID databases are) "
            "while Geryon's own are unset. Read when Geryon starts.";
    s.scopes = settings::kSystemAndUser;
    s.apply = settings::Apply::Restart;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

namespace {

std::map<std::string, std::string> parse_properties(std::string_view text) {
  std::map<std::string, std::string> out;
  for (std::string_view line : split(text, '\n')) {
    line = trim(line);
    if (line.empty() || line.front() == '#' || line.front() == '!') continue;
    const auto eq = line.find('=');
    if (eq == std::string_view::npos) continue;
    out.emplace(std::string(trim(line.substr(0, eq))), std::string(trim(line.substr(eq + 1))));
  }
  return out;
}

std::string get(const std::map<std::string, std::string>& m, const std::string& key) {
  auto it = m.find(key);
  return it == m.end() ? std::string() : it->second;
}

/// Expands one glob pattern (shell-style, '*' and '?' in the last component only).
std::vector<fs::path> expand_glob(std::string_view pattern) {
  const fs::path p = paths::expand_user(pattern);
  const fs::path dir = p.parent_path();
  const std::string leaf = p.filename().string();
  std::vector<fs::path> out;
  if (leaf.find_first_of("*?") == std::string::npos) {
    std::error_code ec;
    if (fs::is_directory(p, ec)) out.push_back(p);
    return out;
  }
  std::error_code ec;
  for (const auto& entry : fs::directory_iterator(dir, ec)) {
    if (entry.is_directory(ec) && glob_match(leaf, entry.path().filename().string())) {
      out.push_back(entry.path());
    }
  }
  std::ranges::sort(out);
  return out;
}

std::string unsupported_reason(const Install& install) {
  const compat::Profile& min = compat::minimum_profile();
  const auto v = Version::parse(install.version);
  const auto vmin = Version::parse(min.ghidra_version);
  if (v && vmin && *v < *vmin) {
    return "Ghidra " + install.version + " is older than the minimum supported " +
           std::string(min.ghidra_version);
  }
  return "Ghidra " + install.version + " has no compatibility profile in this build (newest is " +
         std::string(compat::newest_profile().ghidra_version) + "); see docs/ghidra-releases.md";
}

}  // namespace

Result<Install> read_install(const fs::path& root_in) {
  std::error_code ec;
  const fs::path root = fs::weakly_canonical(paths::expand_user(root_in.string()), ec);
  const fs::path props_file = root / "Ghidra" / "application.properties";
  auto text = read_text_file(props_file);
  if (!text) {
    return fail(Errc::NotFound, root.string() + " is not a Ghidra install (" +
                                    props_file.filename().string() + " missing)");
  }
  Install install;
  install.root = root;
  install.properties = parse_properties(*text);
  if (get(install.properties, "application.name") != "Ghidra") {
    return fail(Errc::InvalidArgument, props_file.string() + " is not a Ghidra application layout");
  }
  install.version = get(install.properties, "application.version");
  install.revision = get(install.properties, "application.revision.ghidra");
  install.build_date = get(install.properties, "application.build.date.short");
  const std::string jmin = get(install.properties, "application.java.min");
  std::from_chars(jmin.data(), jmin.data() + jmin.size(), install.java_min);
  if (!Version::parse(install.version)) {
    return fail(Errc::Parse, props_file.string() + ": unreadable application.version '" +
                                 install.version + "'");
  }
  install.profile = compat::find_profile(install.version);
  return install;
}

Discovery discover(const settings::Store& store) {
  Discovery d;

  auto take_explicit = [&](const std::string& path, std::string by) {
    auto install = read_install(path);
    if (!install) {
      d.rejected.push_back({path, install.error().message});
      d.error = Error{Errc::NotFound, by + " points at " + path + ": " + install.error().message};
      return;
    }
    if (install->profile == nullptr) {
      d.rejected.push_back({install->root, unsupported_reason(*install)});
      d.error = Error{Errc::Unsupported, by + ": " + unsupported_reason(*install)};
      return;
    }
    d.selected = std::move(*install);
    d.selected_by = std::move(by);
  };

  if (const std::string configured = store.get(keys::install_dir); !configured.empty()) {
    take_explicit(configured, "setting " + std::string(keys::install_dir.name));
    return d;
  }
  if (const char* env = std::getenv("GHIDRA_INSTALL_DIR"); env != nullptr && *env != '\0') {
    take_explicit(env, "GHIDRA_INSTALL_DIR");
    return d;
  }

  std::optional<Version> best_version;
  for (const std::string& pattern : store.get(keys::search_paths)) {
    for (const fs::path& candidate : expand_glob(pattern)) {
      auto install = read_install(candidate);
      if (!install) {
        continue;  // e.g. /opt/ghidra-scripts: not an install, not worth reporting
      }
      if (install->profile == nullptr) {
        d.rejected.push_back({install->root, unsupported_reason(*install)});
        continue;
      }
      const auto v = Version::parse(install->version);
      if (!best_version || *v > *best_version) {
        best_version = v;
        d.selected = std::move(*install);
        d.selected_by = "search " + pattern;
      }
    }
  }
  if (!d.selected) {
    d.error = Error{Errc::NotFound,
                    "no supported Ghidra install found; set ghidra.install_dir or GHIDRA_INSTALL_DIR "
                    "(minimum supported release: " +
                        std::string(compat::minimum_profile().ghidra_version) + ")"};
  }
  return d;
}

std::string_view platform_name() {
#if defined(__x86_64__)
  return "linux_x86_64";
#elif defined(__aarch64__)
  return "linux_arm_64";
#else
#error "Geryon supports Linux x86_64 and arm64 only"
#endif
}

std::span<const NativeTool> native_tools() {
  static constexpr NativeTool tools[] = {
      {"decompile", "Ghidra/Features/Decompiler", true, "decompiler process"},
      {"sleigh", "Ghidra/Features/Decompiler", false, "compiles .slaspec processor specs"},
      {"demangler_gnu_v2_41", "GPL/DemanglerGnu", false, "GNU demangler (run as a separate process)"},
      {"demangler_gnu_v2_24", "GPL/DemanglerGnu", false, "GNU demangler, older ABI"},
      {"lzfse", "Ghidra/Features/FileFormats", false, "LZFSE decompression for Apple formats"},
  };
  return tools;
}

NativeLookup find_native(const Install& install, const NativeTool& tool) {
  NativeLookup out;
  out.tool = &tool;
  const fs::path module = install.root / tool.module;
  for (const fs::path& dir : {module / "os" / platform_name(), module / "build" / "os" / platform_name()}) {
    const fs::path candidate = dir / tool.name;
    out.searched.push_back(candidate);
    if (::access(candidate.c_str(), X_OK) == 0) {
      out.path = candidate;
      break;
    }
  }
  return out;
}

fs::path processors_dir(const Install& install) { return install.root / "Ghidra" / "Processors"; }

Result<Java> find_java(const settings::Store& store) {
  std::string exe;
  if (const std::string home = store.get(keys::java_home); !home.empty()) {
    exe = (paths::expand_user(home) / "bin" / "java").string();
  } else if (const char* env = std::getenv("JAVA_HOME"); env != nullptr && *env != '\0') {
    exe = (fs::path(env) / "bin" / "java").string();
  } else {
    exe = "java";
  }
  auto path = find_executable(exe);
  if (!path) return fail(Errc::NotFound, "no Java found (" + exe + ")");

  auto run = run_capture({path->string(), "-version"}, std::chrono::seconds(20));
  if (!run) return std::unexpected(run.error());
  if (run->exit_code != 0) {
    return fail(Errc::Io, path->string() + " -version exited with " + std::to_string(run->exit_code));
  }
  // e.g.: openjdk version "26.0.2" 2026-07-21
  static const std::regex re(R"re(version "([0-9]+)(\.[0-9.]+)?[^"]*")re");
  std::smatch m;
  if (!std::regex_search(run->output, m, re)) {
    return fail(Errc::Parse, "cannot read the Java version from: " + std::string(trim(run->output)));
  }
  Java j;
  j.executable = *path;
  j.version_text = m[1].str() + m[2].str();
  j.major = std::stoi(m[1].str());
  return j;
}

}  // namespace geryon::ghidra_env
