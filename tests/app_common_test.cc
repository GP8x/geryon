// What every executable shares: the list of recent projects.

#include <doctest/doctest.h>

#include <filesystem>
#include <fstream>

#include "geryon/app/recent_projects.hh"
#include "geryon/app/settings_registry.hh"
#include "geryon/project/project_settings.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"
#include "test_support.hh"

using namespace geryon;

TEST_CASE("recent projects: the last remembered first, each said to be there or not") {
  test::TempDir d;
  const test::ScopedEnv state("XDG_STATE_HOME", (d.path() / "state").string());
  settings::Registry registry;
  REQUIRE(app::register_all_settings(registry));
  settings::Store store(registry);
  // Geryon's own list only: Ghidra's comes from wherever Ghidra is.
  REQUIRE(store.set(std::string(project::keys::show_ghidra_recent.name), false, settings::Scope::User));
  const project::Locator here{d.path(), "Here"};
  const project::Locator gone{d.path() / "gone", "Gone"};
  {
    std::ofstream marker(here.marker());
  }
  std::filesystem::create_directories(here.rep());
  REQUIRE(app::remember_project(store, here));
  REQUIRE(app::remember_project(store, gone));
  const auto list = app::recent_projects(store);
  REQUIRE(list.size() == 2);
  CHECK(list[0].locator.name == "Gone");
  CHECK_FALSE(list[0].exists);
  CHECK(list[1].locator.name == "Here");
  CHECK(list[1].locator.dir == d.path());
  CHECK(list[1].exists);
}
