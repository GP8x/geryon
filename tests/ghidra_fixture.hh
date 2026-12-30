#pragma once

#include <optional>

#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/settings/builtin.hh"

namespace geryon::test {

/// The real Ghidra install used by tests that need one, found the same way the app finds it
/// (GHIDRA_INSTALL_DIR, else the default search paths). Tests skip when there is none.
inline const std::optional<ghidra_env::Install>& real_ghidra() {
  static const std::optional<ghidra_env::Install> install = [] {
    settings::Registry reg;
    (void)settings::register_builtin_settings(reg);
    (void)ghidra_env::register_settings(reg);
    settings::Store store(reg);  // defaults only: never the developer's own settings
    auto d = ghidra_env::discover(store);
    return d.selected;
  }();
  return install;
}

}  // namespace geryon::test
