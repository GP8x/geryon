#include "run_cmd.hh"

#include <cstdio>
#include <filesystem>
#include <system_error>

#include "geryon/script/runtime.hh"

namespace geryon::cli {

int run_script(const settings::Store& store, const RunArgs& args) {
  if (args.script_and_args.empty()) {
    std::fprintf(stderr, "geryon-cli run: no script given\n");
    return 64;  // EX_USAGE
  }
  const std::filesystem::path script = args.script_and_args.front();
  std::error_code ec;
  if (!std::filesystem::is_regular_file(script, ec)) {
    std::fprintf(stderr, "geryon-cli run: %s: no such script\n", script.c_str());
    return 66;  // EX_NOINPUT
  }
  // The script writes to this process's own stdout and stderr, and Ctrl+C interrupts it.
  auto runtime = script::Runtime::start({.program_name = "geryon-cli", .signal_handlers = true, .settings = &store, .ambient = {}, .output = {}});
  if (!runtime) {
    std::fprintf(stderr, "geryon-cli run: %s\n", runtime.error().message.c_str());
    return 70;  // EX_SOFTWARE
  }
  const std::vector<std::string> rest(args.script_and_args.begin() + 1, args.script_and_args.end());
  const script::Outcome outcome = (*runtime)->run_file(script, rest);
  if (!outcome.error.empty()) std::fputs(outcome.error.c_str(), stderr);
  return outcome.exit_code;
}

}  // namespace geryon::cli
