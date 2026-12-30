#include "doctor.hh"

#include <cstdio>
#include <string>

#include <nlohmann/json.hpp>

#include "geryon/app/doctor.hh"
#include "geryon/base/version.hh"

namespace geryon::cli {

int run_doctor(const settings::Store& store, const settings::StandardDirs& dirs,
               const std::vector<settings::Diagnostic>& diags, bool json) {
  using Status = app::DoctorCheck::Status;
  const std::vector<app::DoctorCheck> checks = app::run_doctor_checks(store, dirs, diags);
  int failed = 0, warnings = 0;
  for (const auto& c : checks) {
    failed += c.status == Status::Fail ? 1 : 0;
    warnings += c.status == Status::Warn ? 1 : 0;
  }
  const bool ok = failed == 0;

  if (json) {
    nlohmann::ordered_json out;
    out["geryon_version"] = std::string(geryon_version());
    out["ok"] = ok;
    out["checks"] = nlohmann::json::array();
    for (const auto& c : checks) {
      out["checks"].push_back({{"section", c.section}, {"name", c.name},
                               {"status", app::status_name(c.status)}, {"detail", c.detail}});
    }
    std::puts(out.dump(2).c_str());
    return ok ? 0 : 1;
  }

  std::printf("Geryon %.*s doctor\n", static_cast<int>(geryon_version().size()), geryon_version().data());
  std::string section;
  for (const auto& c : checks) {
    if (c.section != section) {
      section = c.section;
      std::printf("\n%s\n", section.c_str());
    }
    std::printf("  %s %-16s %s\n", std::string(app::status_mark(c.status)).c_str(), c.name.c_str(),
                c.detail.c_str());
  }
  std::printf("\n%s: %d failed, %d warnings\n", ok ? "OK" : "PROBLEMS", failed, warnings);
  return ok ? 0 : 1;
}

}  // namespace geryon::cli
