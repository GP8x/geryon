#pragma once

// The standards mode's preprocessor: C17's, macros expanded as
// tokens with hide sets, #if in full intmax_t arithmetic, includes searched as GCC searches them
// (#include_next, #import, #pragma once and guards), and the GNU and MSVC forms headers use
// (__VA_OPT__, ", ## __VA_ARGS__", _Pragma and __pragma, __has_include and its kind). Errors are
// reported and passed by; the parser pulls the tokens, and the output text has line markers.

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "geryon/cparse/monitor.hh"
#include "lexer.hh"

namespace geryon::cparse::c17 {

/// A message, as a compiler gives one.
struct Diagnostic {
  enum class Level : std::uint8_t { Note, Warning, Error };
  Level level = Level::Error;
  std::string file;
  int line = 0;
  int column = 0;
  std::string message;
  /// The includes that led to the file, innermost first: each file and the line it was included at.
  std::vector<std::pair<std::string, int>> included_from;

  /// "In file included from …" lines, then "file:line:col: error: message".
  [[nodiscard]] std::string text() const;
};

struct PreprocessorOptions {
  std::vector<std::string> include_paths;  ///< searched for <x>, and for "x" after its own folder
  std::filesystem::path working_dir;       ///< what a relative path is against
  std::string predefines;                  ///< #define lines read before anything else
  std::vector<std::string> defines;        ///< -D: NAME or NAME=VALUE
  std::vector<std::string> undefines;      ///< -U
  bool keep_output = true;                 ///< write the output text, with line markers
  int error_limit = 100;                   ///< errors before it stops (0: no limit)
  /// A header not found as named is looked for case-insensitively, a backslash taken as a
  /// separator (as MSVC finds them on Windows).
  bool case_insensitive_includes = false;
  /// What __has_feature, __has_extension, __has_attribute, __has_c_attribute and __has_builtin
  /// say, as the compiler of the predefined set said; each operator is there only where
  /// its list has anything. Without a set, Geryon's own short lists answer.
  struct Asks {
    bool given = false;
    std::set<std::string, std::less<>> features, extensions, attributes, c_attributes, builtins;
  } asks;
  const ParseMonitor* monitor = nullptr;
};

/// A macro as defined.
struct Macro {
  std::string name;
  bool function = false;
  std::vector<std::string> params;
  bool variadic = false;  ///< its last parameter takes the rest (named, or __VA_ARGS__)
  std::vector<Token> body;
  int file = -1;  ///< where it was defined (-1: predefined or given on the command line)
  int line = 0;
};

class Preprocessor {
 public:
  explicit Preprocessor(PreprocessorOptions options);
  ~Preprocessor();
  Preprocessor(const Preprocessor&) = delete;
  Preprocessor& operator=(const Preprocessor&) = delete;

  /// A file to preprocess after those before it: found as given, against the working directory,
  /// then in the include paths. One not found is an error.
  void add_file(const std::string& name);
  /// The next token, macros expanded and directives done; Eof once every file is (or the error
  /// limit is reached). Throws ParseCanceled where the monitor cancels.
  Token next();

  /// The files read, by their presumed names (#line's), as tokens' `file` index them.
  [[nodiscard]] const std::vector<std::string>& files() const { return files_; }
  [[nodiscard]] const std::vector<Diagnostic>& diagnostics() const { return diagnostics_; }
  [[nodiscard]] int errors() const { return errors_; }
  /// What the parser reports, in the same list (its include chain worked out from `file`).
  void report(Diagnostic::Level level, const Token& at, std::string message);
  /// The output text so far, line markers and all.
  [[nodiscard]] const std::string& output() const { return output_; }
  /// The object-like macros the files defined (not predefined) and still define, in the order
  /// they were defined, each with its expansion: what the parser makes /defines of.
  [[nodiscard]] std::vector<std::pair<const Macro*, std::vector<Token>>> object_macros();

  struct Impl;

 private:
  std::unique_ptr<Impl> impl_;
  std::vector<std::string> files_;
  std::vector<Diagnostic> diagnostics_;
  int errors_ = 0;
  std::string output_;
};

}  // namespace geryon::cparse::c17
