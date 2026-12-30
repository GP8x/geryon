#include <doctest/doctest.h>

#include <algorithm>

#include "geryon/base/version.hh"
#include "geryon/compat/compat.hh"

using namespace geryon;
using namespace geryon::compat;

TEST_CASE("profiles: ordered, non-empty, internally consistent") {
  REQUIRE_FALSE(profiles().empty());
  for (std::size_t i = 1; i < profiles().size(); ++i) {
    CHECK(*Version::parse(profiles()[i - 1].ghidra_version) < *Version::parse(profiles()[i].ghidra_version));
  }
  for (const Profile& p : profiles()) {
    CAPTURE(p.ghidra_version);
    CHECK(p.program_db_version >= p.program_upgrade_required_before);
    CHECK(p.sla_format_version > 0);
    CHECK_FALSE(p.languages.empty());
    CHECK_FALSE(p.element_ids.empty());
    CHECK(std::ranges::is_sorted(p.element_ids, {}, &IdEntry::name));
    CHECK(std::ranges::is_sorted(p.languages));
    // Every release since 12.x stores AI provenance (the AI provenance indicators rely on it).
    CHECK(Profile::lookup(p.source_types, "AI").has_value());
    CHECK(Profile::lookup(p.program_tables, "Symbols").has_value());
  }
}

TEST_CASE("find_profile: exact, patch releases and unknown versions") {
  const Profile& min = minimum_profile();
  CHECK(find_profile(min.ghidra_version) == &min);
  const auto v = *Version::parse(min.ghidra_version);
  const std::string patch = std::to_string(v.major) + "." + std::to_string(v.minor) + ".7";
  CHECK(find_profile(patch) == &min);  // patch releases share the major.minor profile
  const std::string older = std::to_string(v.major) + "." + std::to_string(v.minor - 1);
  if (v.minor > 0) CHECK(find_profile(older) == nullptr);
  CHECK(find_profile("999.0") == nullptr);
  CHECK(find_profile("not a version") == nullptr);
}

TEST_CASE("lookup: present and absent names") {
  const Profile& p = newest_profile();
  CHECK(Profile::lookup(p.element_ids, "addr").has_value());
  CHECK_FALSE(Profile::lookup(p.element_ids, "no_such_element").has_value());
}
