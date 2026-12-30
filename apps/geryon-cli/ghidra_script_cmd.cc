// geryon-cli ghidra-script: a legacy Ghidra script run in place on a program of a closed
// project by headless Ghidra, its version from before kept for project revert.

#include "ghidra_script_cmd.hh"

#include <chrono>
#include <cstdio>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/process.hh"
#include "geryon/db/database.hh"
#include "geryon/fallback/fallback.hh"
#include "geryon/fallback/ghidra_scripts.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 2;
}

}  // namespace

int run_ghidra_script(settings::Store& store, const GhidraScriptArgs& args) {
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return report(locator.error());
  const std::filesystem::path script = std::filesystem::absolute(args.script);
  std::error_code ec;
  if (!std::filesystem::is_regular_file(script, ec) || (script.extension() != ".java" && script.extension() != ".py")) {
    return report(Error{Errc::InvalidArgument, script.string() + " isn't a Ghidra script (.java or .py)"});
  }
  const auto discovery = ghidra_env::discover(store);
  if (!discovery.selected) return report(discovery.error ? *discovery.error : Error{Errc::NotFound, "no Ghidra install: set ghidra.install_dir"});
  // The version from before, kept as a Save keeps one; the lock taken for it, then let go.
  int before = -1;
  {
    auto p = project::Project::open_for_write(*locator);
    if (!p) return report(p.error());
    const auto [folder, name] = project::split_path(args.program);
    auto files = (*p)->files(folder);
    if (!files) return report(files.error());
    std::optional<project::FileEntry> entry;
    for (project::FileEntry& f : *files) {
      if (f.name == name) entry = std::move(f);
    }
    if (!entry) return report(Error{Errc::NotFound, "no file " + args.program});
    if (!args.read_only) {
      auto current = db::current_buffer_file(entry->item.data_dir);
      if (!current) return report(current.error());
      const std::filesystem::path keep = (*p)->backup_dir(*entry);
      std::filesystem::create_directories(keep, ec);
      std::filesystem::copy_file(*current, keep / current->filename(), std::filesystem::copy_options::overwrite_existing, ec);
      if (ec) return report(Error{Errc::Io, "can't keep the version from before: " + ec.message()});
      if (const std::vector<int> versions = (*p)->backups(*entry); !versions.empty()) before = versions.back();
    }
  }
  fallback::ScriptRun run;
  run.project = *locator;
  run.program = args.program;
  run.script = script;
  run.args = args.script_args;
  run.read_only = args.read_only;
  if (!args.address.empty()) run.address = args.address;
  for (const std::string& kv : args.properties) {
    const auto eq = kv.find('=');
    if (eq == std::string::npos) return report(Error{Errc::InvalidArgument, "a property is KEY=VALUE: " + kv});
    run.properties.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
  }
  const auto stamp = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  const std::filesystem::path dir = paths::user_state_dir() / "fallback";
  std::filesystem::create_directories(dir, ec);
  if (auto written = fallback::write_state_script(dir / "scripts"); !written) return report(written.error());
  if (!run.properties.empty()) {
    run.properties_dir = dir / ("properties-" + std::to_string(stamp));
    if (auto written = fallback::write_properties(run.properties_dir, run.script, run.properties); !written) return report(written.error());
  }
  std::optional<std::filesystem::path> java_home;
  if (auto java = ghidra_env::find_java(store)) java_home = java->executable.parent_path().parent_path();
  const std::int64_t heap = fallback::heap_mib(store, fallback::available_memory_mib());
  auto cmd = fallback::script_command(*discovery.selected, run, dir / "scripts", heap, dir / ("script-" + std::to_string(stamp) + ".log"),
                                      dir / ("script-" + std::to_string(stamp) + ".scriptlog"), java_home);
  if (!cmd) return report(cmd.error());
  // Its environment through env(1): run_capture hands its own on.
  std::vector<std::string> argv{"/usr/bin/env"};
  for (const auto& [k, v] : cmd->env) argv.push_back(k + "=" + v);
  argv.push_back(cmd->program.string());
  argv.insert(argv.end(), cmd->args.begin(), cmd->args.end());
  const auto timeout = std::chrono::minutes(args.timeout_minutes > 0 ? args.timeout_minutes : 24 * 60);
  auto out = run_capture(argv, timeout, 64 * 1024 * 1024);
  if (!out) return report(out.error());
  // What the script printed; what went wrong, to stderr.
  bool errored = false;
  const std::string name = script.stem().string();
  std::size_t at = 0;
  while (at < out->output.size()) {
    const std::size_t end = out->output.find('\n', at);
    const std::string line = out->output.substr(at, end == std::string::npos ? std::string::npos : end - at);
    at = end == std::string::npos ? out->output.size() : end + 1;
    if (line.find(name + ".java> ") != std::string::npos || line.find(name + ".py> ") != std::string::npos) {
      std::printf("%s\n", fallback::script_log_line(line, name).c_str());
    } else if (line.find("SCRIPT ERROR") != std::string::npos || line.find("Script not found") != std::string::npos) {
      errored = true;
      std::fprintf(stderr, "%s\n", line.c_str());
    } else if (args.verbose) {
      std::fprintf(stderr, "%s\n", line.c_str());
    }
  }
  if (out->timed_out) return report(Error{Errc::Canceled, "the script didn't finish in time"});
  if (out->exit_code != 0 || errored) {
    std::fprintf(stderr, "error: the script failed (exit code %d)%s\n", out->exit_code, before >= 0 ? "; geryon-cli project revert brings back the version from before" : "");
    return 1;
  }
  if (before >= 0) std::fprintf(stderr, "kept version %d from before: geryon-cli project revert %s %s %d\n", before, args.project.c_str(), args.program.c_str(), before);
  return 0;
}

}  // namespace geryon::cli
