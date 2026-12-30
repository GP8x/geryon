#pragma once

// Ghidra 12.2's C preprocessor (ghidra.app.util.cparser.CPP.PreProcessor) for the parser's
// Ghidra-compatible mode: macros expanded as text, `/`, `%` and `^` worth 0 in
// #if, headers read again each time they're included (to a depth of 5), and its output (what
// CParserUtils writes to <archive>_CParser.out) byte for byte.

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/cparse/monitor.hh"

namespace geryon::cparse {

/// A #define DefineTable.populateDefineEquates makes an enum of: define_<name> holding <name>.
struct DefineEquate {
  std::string name;
  std::int64_t value = 0;
  /// The defining header's file name, which names the category (/<header>/defines); none for a
  /// define given as an option.
  std::optional<std::string> header;
};

class GhidraPreprocessor {
 public:
  /// `working_dir` stands for Java's user.dir: where `#include "x"` looks first (./x) and what
  /// relative paths are resolved against.
  explicit GhidraPreprocessor(std::filesystem::path working_dir);
  ~GhidraPreprocessor();
  GhidraPreprocessor(const GhidraPreprocessor&) = delete;
  GhidraPreprocessor& operator=(const GhidraPreprocessor&) = delete;

  /// setArgs: -I, -D, -U, -v and -O as getopt reads them; fails where it throws.
  Result<void> set_args(const std::vector<std::string>& args);
  /// addIncludePaths.
  void add_include_paths(const std::vector<std::string>& paths);
  /// Watched by `monitor` (kept by the caller) from here on: each group's file and line, and
  /// Cancel, which makes parse() fail with Errc::Canceled.
  void set_monitor(const ParseMonitor* monitor);
  /// parse(filename): one top-level file, as CParserUtils.parseFile calls it. Ok(false) where
  /// Java returns false (the file isn't found); an error where anything is thrown, its message
  /// the exception's (which CParserUtils wraps in a ParseException); the parse ends there.
  Result<bool> parse(const std::string& filename);

  /// What the preprocessor has printed so far, as its PrintStream wrote it (UTF-8).
  [[nodiscard]] const std::string& output() const;
  /// getParseMessages().
  [[nodiscard]] std::string parse_messages() const;
  /// populateDefineEquates' defines and values, in its (Hashtable) order. Fails where Java
  /// throws (nothing there catches it).
  [[nodiscard]] Result<std::vector<DefineEquate>> define_equates();

  struct Impl;

 private:
  std::unique_ptr<Impl> impl_;
};

}  // namespace geryon::cparse
