#include "geryon/app/doctor.hh"

#include <format>
#include <set>
#include <string>
#include <vector>

#include "geryon/base/process.hh"
#include "geryon/base/strings.hh"
#include "geryon/base/version.hh"
#include "geryon/compat/compat.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/settings/files.hh"
#include "sandbox_probe.hh"

namespace geryon::app {

namespace fs = std::filesystem;

using Status = DoctorCheck::Status;

std::string_view status_name(Status s) {
  switch (s) {
    case Status::Ok: return "ok";
    case Status::Info: return "info";
    case Status::Warn: return "warn";
    case Status::Fail: return "fail";
  }
  return "?";
}

std::string_view status_mark(Status s) {
  switch (s) {
    case Status::Ok: return "✓";
    case Status::Info: return "·";
    case Status::Warn: return "!";
    case Status::Fail: return "✗";
  }
  return "?";
}

namespace {

class Report {
 public:
  void add(std::string section, std::string name, Status status, std::string detail) {
    checks_.push_back({std::move(section), std::move(name), status, std::move(detail)});
  }
  [[nodiscard]] std::vector<DoctorCheck>& checks() { return checks_; }

 private:
  std::vector<DoctorCheck> checks_;
};






void check_ghidra(Report& r, const settings::Store& store) {
  const std::string sec = "Ghidra";
  const ghidra_env::Discovery d = ghidra_env::discover(store);
  for (const auto& rej : d.rejected) {
    r.add(sec, "skipped", Status::Info, rej.path.string() + ": " + rej.reason);
  }
  if (!d.selected) {
    r.add(sec, "install", Status::Fail, d.error ? d.error->message : "no Ghidra install found");
    return;
  }
  const ghidra_env::Install& in = *d.selected;
  r.add(sec, "install", Status::Ok,
        std::format("Ghidra {} at {} (found via {})", in.version, in.root.string(), d.selected_by));
  const compat::Profile& prof = *in.profile;
  r.add(sec, "profile", Status::Ok,
        std::format("compatibility profile {}: program DB v{}, .sla format {}", prof.ghidra_version,
                    prof.program_db_version, prof.sla_format_version));
  if (!in.revision.empty() && in.revision != prof.ghidra_revision) {
    r.add(sec, "revision", Status::Warn,
          std::format("install revision {} differs from the profile's {}; consider re-extracting "
                      "(tools/ghidra-compat/extract.sh)",
                      in.revision, prof.ghidra_revision));
  }

  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    const auto found = ghidra_env::find_native(in, tool);
    if (found.path) {
      r.add(sec, std::string(tool.name), Status::Ok, found.path->string());
    } else {
      r.add(sec, std::string(tool.name), tool.required ? Status::Fail : Status::Warn,
            std::format("not found for {} ({}); looked in {}", ghidra_env::platform_name(),
                        tool.purpose, found.searched.front().parent_path().string() + " and build/os/"));
    }
  }

  auto reg = lang::LanguageRegistry::scan(ghidra_env::processors_dir(in));
  if (!reg) {
    r.add(sec, "languages", Status::Fail, reg.error().to_string());
    return;
  }
  for (const auto& p : reg->problems()) {
    r.add(sec, "languages", Status::Warn, p.file.string() + ": " + p.message);
  }
  std::set<std::string> found_ids, expected_ids(prof.languages.begin(), prof.languages.end());
  int missing_sla = 0;
  int deprecated_without_sla = 0;
  for (const auto& l : reg->all()) {
    found_ids.insert(l.id);
    std::error_code ec;
    if (fs::is_regular_file(l.sla_file, ec)) continue;
    // Deprecated definitions exist only so old programs can be upgraded; they are never
    // compiled, so a missing .sla is expected for them.
    ++(l.deprecated ? deprecated_without_sla : missing_sla);
  }
  if (found_ids == expected_ids) {
    r.add(sec, "languages", Status::Ok,
          std::format("{} language definitions, matching the profile", found_ids.size()));
  } else {
    std::vector<std::string> extra, missing;
    for (const auto& id : found_ids) if (!expected_ids.contains(id)) extra.push_back(id);
    for (const auto& id : expected_ids) if (!found_ids.contains(id)) missing.push_back(id);
    r.add(sec, "languages", Status::Warn,
          std::format("{} found vs {} in the profile ({} extra, {} missing; e.g. {})", found_ids.size(),
                      expected_ids.size(), extra.size(), missing.size(),
                      !extra.empty() ? extra.front() : missing.front()));
  }
  if (missing_sla > 0) {
    r.add(sec, "sla files", Status::Warn,
          std::format("{} languages have no compiled .sla (compile them with Ghidra's sleigh)", missing_sla));
  } else {
    r.add(sec, "sla files", Status::Ok, "every current language has a compiled .sla");
  }
  if (deprecated_without_sla > 0) {
    r.add(sec, "deprecated", Status::Info,
          std::format("{} deprecated languages (kept for upgrading old programs, never compiled)",
                      deprecated_without_sla));
  }

  const int lib = lang::sla_format_version();
  std::optional<int> on_disk;
  for (const auto& l : reg->all()) {
    if (auto v = lang::read_sla_format_version(l.sla_file)) {
      on_disk = *v;
      break;
    }
  }
  if (on_disk && *on_disk == lib && lib == prof.sla_format_version) {
    r.add(sec, "sla format", Status::Ok, std::format("format {} (libsla, profile and install agree)", lib));
  } else {
    r.add(sec, "sla format", Status::Fail,
          std::format("libsla reads format {}, the profile says {}, the install has {}", lib,
                      prof.sla_format_version, on_disk ? std::to_string(*on_disk) : "none"));
  }

  auto java = ghidra_env::find_java(store);
  if (!java) {
    r.add("Java fallback", "java", Status::Warn,
          java.error().message + "; the Java fallback and the test oracle need a JDK");
  } else if (java->major < in.java_min) {
    r.add("Java fallback", "java", Status::Warn,
          std::format("Java {} at {} is older than Ghidra {} needs ({})", java->version_text,
                      java->executable.string(), in.version, in.java_min));
  } else {
    r.add("Java fallback", "java", Status::Ok,
          std::format("Java {} at {} (Ghidra needs ≥ {})", java->version_text,
                      java->executable.string(), in.java_min));
  }
}

void check_python(Report& r) {
  const std::string sec = "Python";
  auto run = run_capture({"python3", "--version"}, std::chrono::seconds(10));
  if (!run || run->exit_code != 0) {
    r.add(sec, "python3", Status::Warn, "python3 not found; scripting needs Python ≥ 3.12");
    return;
  }
  const std::string text(trim(run->output));
  const auto v = Version::parse(text.substr(text.find(' ') + 1));
  const bool new_enough = v && *v >= Version{3, 12, 0, 2};
  r.add(sec, "python3", new_enough ? Status::Ok : Status::Warn,
        new_enough ? text : text + " (scripting needs ≥ 3.12)");
  auto venv = run_capture({"python3", "-I", "-c", "import ensurepip"}, std::chrono::seconds(10));
  if (venv && venv->exit_code == 0) {
    r.add(sec, "venv", Status::Ok, "venv support (ensurepip) available");
  } else {
    r.add(sec, "venv", Status::Warn, "ensurepip missing; install python3-venv for script environments");
  }
}

void check_sandbox(Report& r) {
  const std::string sec = "Sandbox";
  const SandboxCapabilities caps = probe_sandbox();
  r.add(sec, "seccomp", caps.seccomp ? Status::Ok : Status::Fail,
        caps.seccomp ? "available" : "unavailable: the decompiler can't start while security.sandbox is strict");
  r.add(sec, "landlock", caps.landlock_abi > 0 ? Status::Ok : Status::Warn,
        caps.landlock_abi > 0 ? std::format("ABI {}", caps.landlock_abi)
                              : "unavailable: the decompiler is kept off the network, but not from your files");
  r.add(sec, "user namespaces", caps.user_namespaces ? Status::Ok : Status::Info,
        caps.user_namespaces ? "available" : caps.user_namespace_note + "; the decompiler's sandbox doesn't need them");
  if (caps.no_new_privs) {
    r.add(sec, "no_new_privs", Status::Info, "this process already runs with no_new_privs (harmless)");
  }
}

void check_settings(Report& r, const settings::StandardDirs& dirs,
                    const std::vector<settings::Diagnostic>& diags) {
  const std::string sec = "Settings";
  r.add(sec, "system", Status::Info, dirs.system.string());
  r.add(sec, "user", Status::Info, dirs.user.string());
  for (const auto& d : diags) {
    r.add(sec, d.key.empty() ? "file" : d.key, Status::Warn, d.source + ": " + d.message);
  }
}

}  // namespace

std::vector<DoctorCheck> run_doctor_checks(const settings::Store& store, const settings::StandardDirs& dirs,
                                           const std::vector<settings::Diagnostic>& diags) {
  Report r;
  check_ghidra(r, store);
  check_python(r);
  check_sandbox(r);
  check_settings(r, dirs, diags);
  return std::move(r.checks());
}

}  // namespace geryon::app
