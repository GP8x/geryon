#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"

namespace geryon::app {

/// One finding of `doctor` (geryon-cli doctor, and the GUI's first-run setup).
struct DoctorCheck {
  enum class Status { Ok, Info, Warn, Fail };
  std::string section;
  std::string name;
  Status status = Status::Ok;
  std::string detail;
};

[[nodiscard]] std::string_view status_name(DoctorCheck::Status s);
[[nodiscard]] std::string_view status_mark(DoctorCheck::Status s);

/// Checks the Ghidra install, its natives and specs, the Java fallback, Python, the kernel's
/// sandbox support and the settings files.
[[nodiscard]] std::vector<DoctorCheck> run_doctor_checks(const settings::Store& store, const settings::StandardDirs& dirs,
                                                         const std::vector<settings::Diagnostic>& diags);

}  // namespace geryon::app
