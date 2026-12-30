#include <doctest/doctest.h>

#include <sys/stat.h>

#include "geryon/compat/compat.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/settings/builtin.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

using namespace geryon;
using namespace geryon::ghidra_env;

namespace {

/// Writes a minimal fake Ghidra install with the given version.
void fake_install(const test::TempDir& dir, const std::string& rel, const std::string& version) {
  dir.write(rel + "/Ghidra/application.properties",
            "application.name=Ghidra\napplication.version=" + version +
                "\napplication.revision.ghidra=abc123\napplication.java.min=25\n");
}

void make_executable(const std::filesystem::path& p) {
  REQUIRE(write_file_atomic(p, "#!/bin/sh\n"));
  ::chmod(p.c_str(), 0755);
}

struct Env {
  settings::Registry reg;
  std::unique_ptr<settings::Store> store;
  Env() {
    REQUIRE(settings::register_builtin_settings(reg));
    REQUIRE(register_settings(reg));
    store = std::make_unique<settings::Store>(reg);
  }
};

}  // namespace

TEST_CASE("read_install: valid, missing and foreign layouts") {
  test::TempDir dir;
  const std::string supported(compat::minimum_profile().ghidra_version);
  fake_install(dir, "g", supported);
  auto in = read_install(dir.path() / "g");
  REQUIRE(in);
  CHECK(in->version == supported);
  CHECK(in->java_min == 25);
  CHECK(in->profile == &compat::minimum_profile());

  CHECK_FALSE(read_install(dir.path() / "nothing"));
  dir.write("notghidra/Ghidra/application.properties", "application.name=Other\napplication.version=1.0\n");
  CHECK_FALSE(read_install(dir.path() / "notghidra"));

  fake_install(dir, "old", "9.0");
  auto old = read_install(dir.path() / "old");
  REQUIRE(old);
  CHECK(old->profile == nullptr);
}

TEST_CASE("discover: setting > GHIDRA_INSTALL_DIR > newest supported search match") {
  test::TempDir dir;
  const std::string supported(compat::newest_profile().ghidra_version);
  fake_install(dir, "ghidra_a", supported);
  fake_install(dir, "ghidra_b", supported + ".1");  // patch release: same profile, newer
  fake_install(dir, "ghidra_old", "9.0");
  Env env;
  test::ScopedEnv no_env("GHIDRA_INSTALL_DIR", std::nullopt);

  REQUIRE(env.store->set(keys::search_paths.name,
                         settings::StringList{(dir.path() / "ghidra_*").string()}, settings::Scope::User));
  auto d = discover(*env.store);
  REQUIRE(d.selected);
  CHECK(d.selected->root.filename() == "ghidra_b");
  CHECK(d.rejected.size() == 1);  // ghidra_old is unsupported

  {
    test::ScopedEnv envvar("GHIDRA_INSTALL_DIR", (dir.path() / "ghidra_a").string());
    auto e = discover(*env.store);
    REQUIRE(e.selected);
    CHECK(e.selected->root.filename() == "ghidra_a");
    CHECK(e.selected_by == "GHIDRA_INSTALL_DIR");
  }

  REQUIRE(env.store->set(keys::install_dir.name, (dir.path() / "ghidra_old").string(), settings::Scope::User));
  auto explicit_old = discover(*env.store);
  CHECK_FALSE(explicit_old.selected);  // never silently replaced by another install
  REQUIRE(explicit_old.error);
  CHECK(explicit_old.error->code == Errc::Unsupported);
}

TEST_CASE("A project can't choose the Ghidra or the Java that Geryon runs") {
  const Env env;
  for (const std::string_view key : {keys::install_dir.name, keys::search_paths.name, keys::java_home.name}) {
    CAPTURE(key);
    const settings::Spec* spec = env.reg.find(key);
    REQUIRE(spec != nullptr);
    CHECK(spec->scopes.contains(settings::Scope::User));
    CHECK_FALSE(spec->scopes.contains(settings::Scope::Project));
  }
}

TEST_CASE("find_native: os/ first, then build/os/") {
  test::TempDir dir;
  fake_install(dir, "g", std::string(compat::minimum_profile().ghidra_version));
  auto in = read_install(dir.path() / "g");
  REQUIRE(in);
  const NativeTool& decompile = native_tools().front();
  REQUIRE(decompile.name == "decompile");
  CHECK_FALSE(find_native(*in, decompile).path);

  const auto build = in->root / decompile.module / "build" / "os" / platform_name() / decompile.name;
  make_executable(build);
  CHECK(find_native(*in, decompile).path == build);

  const auto release = in->root / decompile.module / "os" / platform_name() / decompile.name;
  make_executable(release);
  CHECK(find_native(*in, decompile).path == release);
}

TEST_CASE("real install: required natives are present") {
  if (!test::real_ghidra()) {
    MESSAGE("skipped: no Ghidra install (set GHIDRA_INSTALL_DIR)");
    return;
  }
  for (const NativeTool& tool : native_tools()) {
    if (!tool.required) continue;
    CAPTURE(tool.name);
    CHECK(find_native(*test::real_ghidra(), tool).path.has_value());
  }
}
