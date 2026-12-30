#include "geryon/app/ghidra_preferences.hh"

#include <cctype>
#include <memory>
#include <string>

#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/project/ghidra_preferences.hh"
#include "geryon/project/recent.hh"

namespace geryon::app {

std::optional<std::filesystem::path> ghidra_settings_dir(const settings::Store& store) {
  auto d = ghidra_env::discover(store);
  if (!d.selected) return std::nullopt;
  const auto& props = d.selected->properties;
  auto prop = [&](const char* k) {
    auto it = props.find(k);
    return it == props.end() ? std::string() : it->second;
  };
  std::string app;
  for (char c : prop("application.name")) {
    if (c != ' ' && c != '\t') app.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return project::ghidra_settings_dir(app, d.selected->version, prop("application.release.name"));
}

void use_ghidra_preferences(settings::Store& store) {
  if (!store.get(ghidra_env::keys::read_preferences)) {
    store.set_ghidra_preferences({}, {});
    return;
  }
  const auto dir = ghidra_settings_dir(store);
  if (!dir) {
    store.set_ghidra_preferences({}, {});
    return;
  }
  auto prefs = std::make_shared<const project::GhidraPreferences>(project::GhidraPreferences::load(*dir));
  std::string source = "Ghidra's preferences, " + prefs->file().string();
  if (prefs->previous_file()) source += " (else " + prefs->previous_file()->string() + ")";
  store.set_ghidra_preferences([prefs](std::string_view name) { return prefs->get(name); }, std::move(source));
}

}  // namespace geryon::app
